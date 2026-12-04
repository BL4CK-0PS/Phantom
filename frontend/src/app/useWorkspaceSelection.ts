import { useCallback, useEffect, useState } from 'react';

export type WorkspaceView = 'investigation' | 'gallery';

export interface WorkspaceSelection {
  view: WorkspaceView;
  /** Selected event, from `?event=`. */
  eventId?: string;
  /** Selected correlation link, from `?edge=`. Event and edge are exclusive. */
  edgeId?: string;
}

function readSelection(): WorkspaceSelection {
  const params = new URLSearchParams(window.location.search);
  return {
    view: params.get('view') === 'gallery' ? 'gallery' : 'investigation',
    eventId: params.get('event') ?? undefined,
    edgeId: params.get('edge') ?? undefined,
  };
}

function writeSelection(selection: WorkspaceSelection): void {
  const params = new URLSearchParams(window.location.search);
  if (selection.view === 'gallery') params.set('view', 'gallery');
  else params.delete('view');
  if (selection.eventId) params.set('event', selection.eventId);
  else params.delete('event');
  if (selection.edgeId) params.set('edge', selection.edgeId);
  else params.delete('edge');

  const query = params.toString();
  window.history.replaceState(
    null,
    '',
    `${window.location.pathname}${query ? `?${query}` : ''}${window.location.hash}`,
  );
}

/**
 * Shared selection for the workspace (frontend guide, "Shared selection").
 *
 * The URL is the single source of truth: the timeline, graph and details all
 * read from it, so they cannot disagree. Selecting an event clears the edge and
 * vice versa.
 */
export function useWorkspaceSelection(): {
  selection: WorkspaceSelection;
  showView: (view: WorkspaceView) => void;
  selectEvent: (eventId: string) => void;
  selectEdge: (edgeId: string) => void;
} {
  const [selection, setSelection] = useState<WorkspaceSelection>(readSelection);

  useEffect(() => {
    const onPopState = () => setSelection(readSelection());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const showView = useCallback(
    (view: WorkspaceView) => {
      const next: WorkspaceSelection = { ...selection, view };
      writeSelection(next);
      setSelection(next);
    },
    [selection],
  );

  const selectEvent = useCallback((eventId: string) => {
    const next: WorkspaceSelection = { view: 'investigation', eventId };
    writeSelection(next);
    setSelection(next);
  }, []);

  const selectEdge = useCallback((edgeId: string) => {
    const next: WorkspaceSelection = { view: 'investigation', edgeId };
    writeSelection(next);
    setSelection(next);
  }, []);

  return { selection, showView, selectEvent, selectEdge };
}
