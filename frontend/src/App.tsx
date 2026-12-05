import { useTheme } from './app/useTheme';
import { useWorkspaceSelection, type WorkspaceView } from './app/useWorkspaceSelection';
import { InvestigationPreview } from './app/InvestigationPreview';
import { ComponentGallery } from './app/gallery/ComponentGallery';

const NAV_LINKS: { view: WorkspaceView; label: string; href: string }[] = [
  { view: 'investigation', label: 'Investigation', href: '?' },
  { view: 'gallery', label: 'Component gallery', href: '?view=gallery' },
];

function PhantomMark() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 28 28"
      width="24"
      height="24"
      fill="none"
      focusable="false"
      className="shrink-0"
    >
      <polygon
        points="14,2.5 24,8.25 24,19.75 14,25.5 4,19.75 4,8.25"
        className="stroke-focus fill-surface-inset"
        strokeWidth="1.75"
      />
      <circle cx="14" cy="14" r="4" className="stroke-evidence-observed" strokeWidth="1.75" />
      <circle cx="14" cy="14" r="1.5" className="fill-text" />
    </svg>
  );
}

function ThemeIcon({ dark }: { dark: boolean }) {
  if (dark) {
    return (
      <svg
        aria-hidden="true"
        viewBox="0 0 16 16"
        width="13"
        height="13"
        fill="none"
        focusable="false"
      >
        <path
          d="M12.9 10.6A5.6 5.6 0 0 1 5.4 3.1a5.6 5.6 0 1 0 7.5 7.5Z"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      width="13"
      height="13"
      fill="none"
      focusable="false"
    >
      <circle cx="8" cy="8" r="3" stroke="currentColor" strokeWidth="1.4" />
      <path
        d="M8 1.5v1.5M8 13v1.5M1.5 8H3M13 8h1.5M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
      />
    </svg>
  );
}

function App() {
  const { theme, toggleTheme } = useTheme();
  const { selection, showView, selectEvent, selectEdge } = useWorkspaceSelection();

  return (
    <div className="bg-surface text-text flex min-h-screen flex-col">
      <header className="border-border-subtle bg-surface-raised border-b">
        <div className="mx-auto flex w-full max-w-[110rem] flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5">
          <div className="flex items-center gap-2.5">
            <PhantomMark />
            <div className="flex flex-wrap items-baseline gap-x-2.5">
              <span className="text-sm font-semibold tracking-tight">PHANTOM</span>
              <span className="text-text-muted hidden text-xs sm:inline">
                Make the suspicious visible. Make the evidence connected.
              </span>
            </div>
          </div>

          <nav
            aria-label="Sections"
            className="border-border-subtle bg-surface-inset ml-auto flex items-center gap-0.5 rounded-lg border p-0.5"
          >
            {NAV_LINKS.map((link) => {
              const current = selection.view === link.view;
              return (
                <a
                  key={link.view}
                  href={link.href}
                  aria-current={current ? 'page' : undefined}
                  className={`rounded-md px-2.5 py-1 text-xs transition-colors ${
                    current
                      ? 'bg-surface-raised text-text border-border-subtle border font-medium shadow-2xs'
                      : 'text-text-muted hover:text-text border border-transparent'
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
            className="border-border-subtle bg-surface-raised text-text-muted hover:border-border hover:text-text inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors"
          >
            <ThemeIcon dark={theme === 'dark'} />
            <span>{theme === 'dark' ? 'Dark' : 'Light'}</span>
          </button>
        </div>
      </header>

      <main className="mx-auto flex min-h-0 w-full max-w-[110rem] flex-1 flex-col px-4 py-3.5">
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

      <footer className="border-border-subtle bg-surface-raised/60 border-t px-4 py-1.5">
        <p className="text-text-muted mx-auto flex w-full max-w-[110rem] items-center justify-between gap-2 text-[0.6875rem]">
          <span>
            Preview build · hand-written fixture data, no API connected. Not operational evidence.
          </span>
          <span className="hidden font-mono sm:inline">schema v1.0</span>
        </p>
      </footer>
    </div>
  );
}

export default App;
