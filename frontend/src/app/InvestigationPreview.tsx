import { InvestigationWorkspace } from '../features/investigation/InvestigationWorkspace';
import {
  previewEnrichment,
  previewEvents,
  previewGraph,
  previewInvestigation,
  previewRisk,
  previewSensors,
} from '../features/investigation/__fixtures__/previewScenario';
import type { WorkspaceSelection } from './useWorkspaceSelection';

export interface InvestigationPreviewProps {
  selection: WorkspaceSelection;
  onSelectEvent: (eventId: string) => void;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onClearSelection: () => void;
  onOpenReports?: () => void;
}

/**
 * Fixture-backed workspace. No fetching happens here yet: the preview scenario
 * stands in for `GET /investigations/{id}` and friends until `phantom-api` is
 * live (tracked in the frontend guide). Enrichment is shown only once an event
 * is selected, mirroring the per-event lookup.
 */
export function InvestigationPreview({
  selection,
  onSelectEvent,
  onSelectNode,
  onSelectEdge,
  onClearSelection,
  onOpenReports,
}: InvestigationPreviewProps) {
  const selectedEventId = selection.eventId;

  return (
    <div className="flex min-h-0 flex-1 flex-col" data-testid="investigation-preview">
      <InvestigationWorkspace
        status="ready"
        investigation={previewInvestigation}
        events={previewEvents}
        graph={previewGraph}
        sensors={previewSensors}
        risk={previewRisk}
        enrichment={selectedEventId ? previewEnrichment : null}
        selectedEventId={selectedEventId}
        selectedNodeId={selection.nodeId}
        selectedEdgeId={selection.edgeId}
        onSelectEvent={onSelectEvent}
        onSelectNode={onSelectNode}
        onSelectEdge={onSelectEdge}
        onClearSelection={onClearSelection}
        onOpenReports={onOpenReports}
      />
    </div>
  );
}
