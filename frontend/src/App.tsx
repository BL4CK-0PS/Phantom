import { useTheme } from './app/useTheme';
import { useWorkspaceSelection, type WorkspaceView } from './app/useWorkspaceSelection';
import { InvestigationPreview } from './app/InvestigationPreview';
import { ComponentGallery } from './app/gallery/ComponentGallery';
import { ControllerScreen } from './features/controller/ControllerScreen';
import { DashboardScreen } from './features/dashboard/DashboardScreen';
import { EnvironmentScreen } from './features/environment/EnvironmentScreen';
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
} from './features/preview/previewScreens';
import { ReportsScreen } from './features/reports/ReportsScreen';

const NAV_LINKS: { view: WorkspaceView; label: string; href: string }[] = [
  { view: 'dashboard', label: 'Dashboard', href: '?view=dashboard' },
  { view: 'investigation', label: 'Investigation', href: '?' },
  { view: 'environment', label: 'Environment', href: '?view=environment' },
  { view: 'controller', label: 'Controller', href: '?view=controller' },
  { view: 'reports', label: 'Reports', href: '?view=reports' },
  { view: 'gallery', label: 'Component gallery', href: '?view=gallery' },
];

function App() {
  const { theme, toggleTheme } = useTheme();
  const { selection, showView, selectEvent, selectNode, selectEdge, clearSelection } =
    useWorkspaceSelection();

  const openInvestigation = (eventId?: string) => {
    if (eventId) {
      selectEvent(eventId);
    } else {
      showView('investigation');
    }
  };

  return (
    <div className="bg-surface text-text flex min-h-screen flex-col">
      <header className="no-print border-border-subtle bg-surface-raised border-b">
        <div className="mx-auto flex w-full max-w-[110rem] flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2">
          <div className="flex items-baseline gap-2">
            <span className="text-base font-semibold tracking-tight">Phantom</span>
            <span className="text-text-muted hidden text-xs sm:inline">
              Make the suspicious visible.
            </span>
          </div>

          <nav aria-label="Sections" className="ml-auto flex flex-wrap items-center gap-1">
            {NAV_LINKS.map((link) => {
              const current = selection.view === link.view;
              return (
                <a
                  key={link.view}
                  href={link.href}
                  aria-current={current ? 'page' : undefined}
                  className={`rounded-md px-2 py-1 text-xs ${
                    current
                      ? 'bg-surface-inset text-text font-medium'
                      : 'text-text-muted hover:text-text'
                  }`}
                  onClick={(event) => {
                    event.preventDefault();
                    showView(link.view);
                  }}
                >
                  {link.label}
                </a>
              );
            })}
          </nav>

          <button
            type="button"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="border-border-subtle text-text-muted hover:border-border hover:text-text rounded-md border px-2 py-1 text-xs"
          >
            <span aria-hidden="true">{theme === 'dark' ? '◐' : '☀'}</span>{' '}
            {theme === 'dark' ? 'Dark' : 'Light'}
          </button>
        </div>
      </header>

      <main className="mx-auto flex min-h-0 w-full max-w-[110rem] min-w-0 flex-1 flex-col px-3 py-3">
        {selection.view === 'gallery' ? (
          <ComponentGallery />
        ) : selection.view === 'dashboard' ? (
          <DashboardScreen
            overview={previewDashboard}
            investigations={previewInvestigations}
            recentEvents={previewEvents}
            recentExecutions={previewExecutions}
            isSyntheticPreview
            onOpenInvestigation={openInvestigation}
            onNavigate={(view) => showView(view)}
          />
        ) : selection.view === 'environment' ? (
          <EnvironmentScreen
            assets={previewAssets}
            relationships={previewAssetRelationships}
            firewallStates={previewFirewallStates}
            blockedEvents={previewBlockedEvents}
            isSyntheticPreview
            onSelectEvent={selectEvent}
            onNavigate={(view) => showView(view)}
          />
        ) : selection.view === 'controller' ? (
          <ControllerScreen
            policies={previewPolicies}
            executions={previewExecutions}
            auditRecords={previewAuditRecords}
            isSyntheticPreview
            onSelectEvidence={selectEvent}
            onNavigate={(view) => showView(view)}
          />
        ) : selection.view === 'reports' ? (
          <ReportsScreen
            investigation={previewInvestigation}
            summaryItems={previewReportSummary}
            attackContext={previewAttackContext}
            graph={previewGraph}
            events={previewEvents}
            sensors={previewDashboard.sensors}
            risk={previewRisk}
            enrichment={previewEnrichment}
            executions={previewExecutions.filter(
              (exec) => exec.investigationId === previewInvestigation.id,
            )}
            quarantinedCount={previewDashboard.quarantinedLast24h}
            isSyntheticPreview
            onSelectEvent={selectEvent}
            onNavigate={(view) => showView(view)}
          />
        ) : (
          <InvestigationPreview
            selection={selection}
            onSelectEvent={selectEvent}
            onSelectNode={selectNode}
            onSelectEdge={selectEdge}
            onClearSelection={clearSelection}
            onOpenReports={() => showView('reports')}
          />
        )}
      </main>

      <footer className="no-print border-border-subtle border-t px-3 py-1.5">
        <p className="text-text-muted mx-auto w-full max-w-[110rem] text-[0.6875rem]">
          Preview build · synthetic fixture data, no API connected. Not operational evidence.
        </p>
      </footer>
    </div>
  );
}

export default App;
