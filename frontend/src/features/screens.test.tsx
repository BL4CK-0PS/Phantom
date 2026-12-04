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
  previewPolicies,
  previewReportSummary,
  previewRisk,
} from './preview/previewScreens';
import { ReportsScreen } from './reports/ReportsScreen';

describe('Remaining P0 screens', () => {
  it('renders Operations Dashboard with separate risk/confidence and sensor health', async () => {
    const user = userEvent.setup();
    const onOpenInvestigation = vi.fn();

    render(
      <DashboardScreen
        overview={previewDashboard}
        recentEvents={previewEvents}
        recentExecutions={previewExecutions}
        isSyntheticPreview
        onOpenInvestigation={onOpenInvestigation}
      />,
    );

    expect(screen.getByTestId('dashboard-screen')).toBeInTheDocument();
    expect(screen.getByText(/Synthetic preview fixture/i)).toBeInTheDocument();
    expect(screen.getByText('Events (24h)')).toBeInTheDocument();
    expect(screen.getByText('Quarantined (24h)')).toBeInTheDocument();
    expect(screen.getByText('Confidence: Moderate (0.74)')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Open workspace' }));
    expect(onOpenInvestigation).toHaveBeenCalled();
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

  it('renders Intelligence & Reporting with grounded evidence distinctions and correlation quality', () => {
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
        quarantinedCount={1}
        isSyntheticPreview
      />,
    );

    const screenEl = screen.getByTestId('reports-screen');
    expect(within(screenEl).getByText(/Evidence-grounded summary/i)).toBeInTheDocument();
    expect(within(screenEl).getAllByText('Predicted (model output)').length).toBeGreaterThanOrEqual(
      1,
    );
    expect(within(screenEl).getByText(/Context · MISP enrichment/i)).toBeInTheDocument();
    expect(within(screenEl).getByText(/Correlation quality/i)).toBeInTheDocument();
    expect(within(screenEl).getByText(/Quarantined inputs:/i)).toBeInTheDocument();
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
