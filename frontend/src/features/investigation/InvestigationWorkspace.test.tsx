import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../../App';
import {
  previewEnrichment,
  previewEvents,
  previewGraph,
  previewInvestigation,
  previewRisk,
  previewSensors,
} from './__fixtures__/previewScenario';
import { InvestigationWorkspace } from './InvestigationWorkspace';

describe('InvestigationWorkspace', () => {
  it('renders an honest empty investigation state', () => {
    render(
      <InvestigationWorkspace
        status="empty"
        investigation={{
          ...previewInvestigation,
          title: 'Empty probe investigation',
        }}
        events={[]}
        graph={{ nodes: [], edges: [] }}
        sensors={[]}
        risk={null}
        onSelectEvent={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );

    expect(screen.getByText('Empty investigation')).toBeInTheDocument();
    expect(screen.getByText('Nothing linked yet')).toBeInTheDocument();
    expect(
      screen.getByText('Not assessed. No risk assessment is available for this investigation.'),
    ).toBeInTheDocument();
    expect(screen.getByText('Not reported. No confidence value is available.')).toBeInTheDocument();
    expect(screen.getByText('Select an event')).toBeInTheDocument();
  });

  it('renders accessible loading states without claiming data', () => {
    render(
      <InvestigationWorkspace
        status="loading"
        investigation={null}
        events={[]}
        graph={{ nodes: [], edges: [] }}
        sensors={[]}
        onSelectEvent={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );

    expect(screen.getByRole('heading', { name: 'Loading investigation…' })).toBeInTheDocument();
    const statuses = screen.getAllByRole('status');
    expect(statuses.length).toBeGreaterThanOrEqual(4);
    expect(screen.getByText('Loading investigation timeline')).toBeInTheDocument();
    expect(screen.getByText('Loading evidence graph')).toBeInTheDocument();
    expect(screen.getByText('Loading risk and confidence')).toBeInTheDocument();
    expect(screen.getByText('Loading evidence details')).toBeInTheDocument();
  });

  it('displays selected event provenance, degraded flags, inferred links and predicted labels', async () => {
    const user = userEvent.setup();
    const onSelectEvent = vi.fn();
    const onSelectEdge = vi.fn();

    const inferredEvent = previewEvents.find((event) => event.evidenceType === 'inferred')!;
    const degradedEvent = previewEvents.find(
      (event) => event.id === 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G',
    )!;

    const { rerender } = render(
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={previewEvents}
        graph={previewGraph}
        sensors={previewSensors}
        risk={previewRisk}
        enrichment={previewEnrichment}
        selectedEventId={degradedEvent.id}
        onSelectEvent={onSelectEvent}
        onSelectEdge={onSelectEdge}
      />,
    );

    const detailsPanel = screen.getByRole('region', { name: 'Evidence details' });
    expect(within(detailsPanel).getByTestId('process-details')).toHaveTextContent('curl');
    expect(within(detailsPanel).getByTestId('process-details')).toHaveTextContent('/usr/bin/curl');
    expect(within(detailsPanel).getByTestId('provenance-block')).toHaveTextContent(
      'network_attempts.jsonl',
    );
    expect(within(detailsPanel).getByTestId('provenance-block')).toHaveTextContent('byte 88');
    expect(within(detailsPanel).getByText('Trace truncated')).toBeInTheDocument();
    expect(within(detailsPanel).getByTestId('enrichment-note')).toHaveTextContent(
      'misp:event:1842',
    );

    // Risk and confidence remain independent sections
    const assessmentPanel = screen.getByRole('region', { name: 'Risk and confidence' });
    expect(within(assessmentPanel).getByTestId('risk-score')).toHaveTextContent('72');
    expect(within(assessmentPanel).getByTestId('confidence-value')).toHaveTextContent('0.74');

    // Switch to inferred event and verify supporting DERIVED_FROM navigation
    rerender(
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={previewEvents}
        graph={previewGraph}
        sensors={previewSensors}
        risk={previewRisk}
        selectedEventId={inferredEvent.id}
        onSelectEvent={onSelectEvent}
        onSelectEdge={onSelectEdge}
      />,
    );

    expect(within(detailsPanel).getByText('Supporting & linked evidence')).toBeInTheDocument();
    await user.click(
      within(detailsPanel).getByRole('button', { name: /Command received in decoy session/i }),
    );
    expect(onSelectEvent).toHaveBeenCalledWith('evt_01JQ8K3M4N5P6R7S8T9V0W1X2E');
  });

  it('displays correlation edge details and lets the analyst select supporting events', async () => {
    const user = userEvent.setup();
    const onSelectEvent = vi.fn();

    render(
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={previewEvents}
        graph={previewGraph}
        sensors={previewSensors}
        risk={previewRisk}
        selectedEdgeId="lnk_firewall_time_window"
        onSelectEvent={onSelectEvent}
        onSelectEdge={vi.fn()}
      />,
    );

    const detailsPanel = screen.getByRole('region', { name: 'Evidence details' });
    expect(within(detailsPanel).getByText('Selected correlation')).toBeInTheDocument();
    expect(
      within(detailsPanel).getByText(/denied connection may not expose a source port/i),
    ).toBeInTheDocument();

    await user.click(
      within(detailsPanel).getByRole('button', { name: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G' }),
    );
    expect(onSelectEvent).toHaveBeenCalledWith('evt_01JQ8K3M4N5P6R7S8T9V0W1X2G');
  });

  it('supports keyboard navigation, Enter/Space activation, Escape clear, and screen-reader announcements', async () => {
    const user = userEvent.setup();
    const onSelectEvent = vi.fn();
    const onSelectNode = vi.fn();
    const onSelectEdge = vi.fn();
    const onClearSelection = vi.fn();

    const { rerender } = render(
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={previewEvents}
        graph={previewGraph}
        sensors={previewSensors}
        risk={previewRisk}
        onSelectEvent={onSelectEvent}
        onSelectNode={onSelectNode}
        onSelectEdge={onSelectEdge}
        onClearSelection={onClearSelection}
      />,
    );

    const graphContainer = screen.getByTestId('evidence-graph');
    const eventNode = graphContainer.querySelector<HTMLElement>(
      '.react-flow__node[data-id="evt_01JQ8K3M4N5P6R7S8T9V0W1X2E"]',
    );
    const sensorNode = graphContainer.querySelector<HTMLElement>(
      '.react-flow__node[data-id="sensor_bs_01"]',
    );
    expect(eventNode).not.toBeNull();
    expect(sensorNode).not.toBeNull();

    // Enter activates an event node
    fireEvent.keyDown(eventNode!, { key: 'Enter' });
    expect(onSelectEvent).toHaveBeenCalledWith('evt_01JQ8K3M4N5P6R7S8T9V0W1X2E');

    // Space activates a non-event node (e.g. sensor)
    fireEvent.keyDown(sensorNode!, { key: ' ' });
    expect(onSelectNode).toHaveBeenCalledWith('sensor_bs_01');

    // Arrow navigation moves focus cleanly across nodes
    eventNode!.focus();
    expect(document.activeElement).toBe(eventNode);
    fireEvent.keyDown(eventNode!, { key: 'ArrowRight' });
    expect(document.activeElement).not.toBe(eventNode);

    // Selecting a node announces it and Escape clears selection
    rerender(
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={previewEvents}
        graph={previewGraph}
        sensors={previewSensors}
        risk={previewRisk}
        selectedNodeId="sensor_sr_01"
        onSelectEvent={onSelectEvent}
        onSelectNode={onSelectNode}
        onSelectEdge={onSelectEdge}
        onClearSelection={onClearSelection}
      />,
    );

    expect(screen.getByTestId('graph-announcer')).toHaveTextContent(
      /Selected Sensor: Suricata sr-01/i,
    );
    expect(screen.getByTestId('node-details')).toHaveTextContent('Suricata sr-01');
    expect(screen.getByTestId('node-details')).toHaveTextContent('Degraded');

    fireEvent.keyDown(graphContainer, { key: 'Escape' });
    expect(onClearSelection).toHaveBeenCalled();

    // Accessible outline toggle renders all 8 node kinds & edges as semantic buttons
    await user.click(screen.getByRole('button', { name: 'Accessible outline' }));
    const outline = screen.getByTestId('graph-accessible-outline');
    expect(outline).toBeInTheDocument();
    expect(within(outline).getByText(/Investigation \(1\)/i)).toBeInTheDocument();
    expect(within(outline).getByText(/Policy \(1\)/i)).toBeInTheDocument();
    expect(within(outline).getByText(/Action \(1\)/i)).toBeInTheDocument();
    await user.click(
      within(outline).getByRole('button', { name: /^Isolate decoy on high risk egress$/i }),
    );
    expect(onSelectNode).toHaveBeenCalledWith('pol_01JQ8K3M4N5P6R7S8T9V0W1P01');
  });

  it('displays sensor rule tags safely for Falco/Suricata telemetry without altering evidence kind', () => {
    const falcoEvent = {
      ...previewEvents[0],
      id: 'evt_falco_tags_01',
      source: { sensor: 'falco' as const, sensorId: 'fl-01' },
      eventType: 'runtime_alert' as const,
      rule: {
        name: 'PHANTOM Sensitive Host Path Access from Container',
        severity: 'Warning',
      },
      process: {
        pid: 18499,
        name: 'cat',
        exe: '/usr/bin/cat',
        cmdline: 'cat /etc/shadow',
        containerId: '8f3c2a1b4e5d',
      },
      data: {
        container_name: 'comm-agent',
        tags: ['phantom', 'credential_access', 'T1003'],
      },
    };

    render(
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={[falcoEvent]}
        graph={{ nodes: [], edges: [] }}
        sensors={[{ sensorId: 'fl-01', sensor: 'falco', status: 'ok' }]}
        selectedEventId="evt_falco_tags_01"
        onSelectEvent={vi.fn()}
        onSelectEdge={vi.fn()}
      />,
    );

    const detailsPanel = screen.getByRole('region', { name: 'Evidence details' });
    expect(within(detailsPanel).getByTestId('sensor-rule-tags')).toHaveTextContent('T1003');
    expect(within(detailsPanel).getByTestId('process-details')).toHaveTextContent('comm-agent');
    expect(within(detailsPanel).getByText('Warning')).toBeInTheDocument();
  });
});

describe('App synchronization, gallery and theme switching', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    document.documentElement.dataset.theme = 'light';
    window.localStorage.clear();
  });

  it('synchronizes timeline selection with URL and evidence details, switches themes, and opens the gallery', async () => {
    const user = userEvent.setup();
    render(<App />);

    // Theme toggle switches between light and dark
    const themeToggle = screen.getByRole('button', { name: /Switch to dark theme/i });
    await user.click(themeToggle);
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(screen.getByRole('button', { name: /Switch to light theme/i })).toBeInTheDocument();

    // Selecting an event updates URL and details panel
    const timeline = screen.getByRole('list', { name: 'Investigation event timeline' });
    const predictedButton = within(timeline).getByRole('button', {
      name: /Evidence type: predicted/i,
    });
    await user.click(predictedButton);
    expect(window.location.search).toContain('event=evt_01JQ8K3M4N5P6R7S8T9V0W1X2M');
    expect(predictedButton).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('region', { name: 'Evidence details' })).toHaveTextContent(
      'intent_output_log.jsonl',
    );

    // Gallery view renders via keyboard/click navigation
    const galleryLink = screen.getByRole('link', { name: 'Component gallery' });
    await user.click(galleryLink);
    expect(screen.getByTestId('component-gallery')).toBeInTheDocument();
    expect(window.location.search).toContain('view=gallery');
  });
});
