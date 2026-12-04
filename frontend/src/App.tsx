import { useTheme } from './app/useTheme';
import { useWorkspaceSelection, type WorkspaceView } from './app/useWorkspaceSelection';
import { InvestigationPreview } from './app/InvestigationPreview';
import { ComponentGallery } from './app/gallery/ComponentGallery';

const NAV_LINKS: { view: WorkspaceView; label: string; href: string }[] = [
  { view: 'investigation', label: 'Investigation', href: '?' },
  { view: 'gallery', label: 'Component gallery', href: '?view=gallery' },
];

function App() {
  const { theme, toggleTheme } = useTheme();
  const { selection, showView, selectEvent, selectEdge } = useWorkspaceSelection();

  return (
    <div className="flex min-h-screen flex-col bg-surface text-text">
      <header className="border-b border-border-subtle bg-surface-raised">
        <div className="mx-auto flex w-full max-w-[110rem] flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2">
          <div className="flex items-baseline gap-2">
            <span className="text-base font-semibold tracking-tight">Phantom</span>
            <span className="hidden text-xs text-text-muted sm:inline">
              Make the suspicious visible.
            </span>
          </div>

          <nav aria-label="Sections" className="ml-auto flex items-center gap-1">
            {NAV_LINKS.map((link) => {
              const current = selection.view === link.view;
              return (
                <a
                  key={link.view}
                  href={link.href}
                  aria-current={current ? 'page' : undefined}
                  className={`rounded-md px-2 py-1 text-xs ${
                    current
                      ? 'bg-surface-inset font-medium text-text'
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
            className="rounded-md border border-border-subtle px-2 py-1 text-xs text-text-muted hover:border-border hover:text-text"
          >
            <span aria-hidden="true">{theme === 'dark' ? '◐' : '☀'}</span>{' '}
            {theme === 'dark' ? 'Dark' : 'Light'}
          </button>
        </div>
      </header>

      <main className="mx-auto flex min-h-0 w-full max-w-[110rem] flex-1 flex-col px-3 py-3">
        {selection.view === 'gallery' ? (
          <ComponentGallery />
        ) : (
          <InvestigationPreview
            selection={selection}
            onSelectEvent={selectEvent}
            onSelectEdge={selectEdge}
          />
        )}
      </main>

      <footer className="border-t border-border-subtle px-3 py-1.5">
        <p className="mx-auto w-full max-w-[110rem] text-[0.6875rem] text-text-muted">
          Preview build · hand-written fixture data, no API connected. Not operational evidence.
        </p>
      </footer>
    </div>
  );
}

export default App;
