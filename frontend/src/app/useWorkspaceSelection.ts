import { useCallback, useEffect, useState } from 'react';

export type WorkspaceView =
  'dashboard' | 'investigation' | 'environment' | 'controller' | 'reports' | 'gallery';

const NON_DEFAULT_VIEWS: ReadonlySet<string> = new Set([
  'dashboard',
  'environment',
  'controller',
  'reports',
  'gallery',
]);

export interface WorkspaceSelection {
  view: WorkspaceView;
  /** Selected investigation, from `?investigation=`. */
  investigationId?: string;
  /** Selected event, from `?event=`. */
  eventId?: string;
  /** Selected non-event graph node, from `?node=`. Event, node and edge are exclusive. */
  nodeId?: string;
  /** Selected correlation link, from `?edge=`. Event, node and edge are exclusive. */
  edgeId?: string;
}

function readSelection(): WorkspaceSelection {
  const params = new URLSearchParams(window.location.search);
  const rawView = params.get('view');
  const view: WorkspaceView =
    rawView && NON_DEFAULT_VIEWS.has(rawView) ? (rawView as WorkspaceView) : 'investigation';
  return {
    view,
    investigationId: params.get('investigation') ?? undefined,
    eventId: params.get('event') ?? undefined,
    nodeId: params.get('node') ?? undefined,
    edgeId: params.get('edge') ?? undefined,
  };
}

function writeSelection(selection: WorkspaceSelection): void {
  const params = new URLSearchParams(window.location.search);
  if (selection.view !== 'investigation') params.set('view', selection.view);
  else params.delete('view');
  if (selection.investigationId) params.set('investigation', selection.investigationId);
  else params.delete('investigation');
  if (selection.eventId) params.set('event', selection.eventId);
  else params.delete('event');
  if (selection.nodeId) params.set('node', selection.nodeId);
  else params.delete('node');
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
 * read from it, so they cannot disagree. Selecting an event, non-event node,
 * or edge clears the other two.
 */
export function useWorkspaceSelection(): {
  selection: WorkspaceSelection;
  showView: (view: WorkspaceView) => void;
  selectInvestigation: (investigationId: string) => void;
  selectEvent: (eventId: string) => void;
  selectNode: (nodeId: string) => void;
  selectEdge: (edgeId: string) => void;
  clearSelection: () => void;
} {
  const [selection, setSelection] = useState<WorkspaceSelection>(readSelection);

  useEffect(() => {
    const onPopState = () => setSelection(readSelection());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const showView = useCallback((view: WorkspaceView) => {
    setSelection((previous) => {
      const next: WorkspaceSelection = { ...previous, view };
      writeSelection(next);
      return next;
    });
  }, []);

  const selectInvestigation = useCallback((investigationId: string) => {
    setSelection((previous) => {
      const next: WorkspaceSelection = {
        view: previous.view,
        investigationId,
      };
      writeSelection(next);
      return next;
    });
  }, []);

  const selectEvent = useCallback((eventId: string) => {
    setSelection((previous) => {
      const next: WorkspaceSelection = {
        view: 'investigation',
        investigationId: previous.investigationId,
        eventId,
      };
      writeSelection(next);
      return next;
    });
  }, []);

  const selectNode = useCallback((nodeId: string) => {
    setSelection((previous) => {
      const next: WorkspaceSelection = {
        view: 'investigation',
        investigationId: previous.investigationId,
        nodeId,
      };
      writeSelection(next);
      return next;
    });
  }, []);

  const selectEdge = useCallback((edgeId: string) => {
    setSelection((previous) => {
      const next: WorkspaceSelection = {
        view: 'investigation',
        investigationId: previous.investigationId,
        edgeId,
      };
      writeSelection(next);
      return next;
    });
  }, []);

  const clearSelection = useCallback(() => {
    setSelection((previous) => {
      const next: WorkspaceSelection = {
        view: previous.view,
        investigationId: previous.investigationId,
      };
      writeSelection(next);
      return next;
    });
  }, []);

  return {
    selection,
    showView,
    selectInvestigation,
    selectEvent,
    selectNode,
    selectEdge,
    clearSelection,
  };
}
