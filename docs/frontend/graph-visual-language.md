# Investigation Graph Visual Language & Accessibility

**Owner:** Kesivarshni · **Consumer:** Amirtha · **References:** [UI design system](ui-design-system.md), [Architecture §5.5](../PHANTOM_Complete_Architecture.md#55-investigation-graph), [Domain graph contract](../../crates/phantom-domain/src/investigation.rs)

This document specifies the visual encoding, evidence semantics, keyboard navigation, and screen-reader accessibility of PHANTOM's Investigation Evidence Graph (`frontend/src/features/investigation/graph/`).

---

## 1. Node Types & Visual Encoding

Every node type is identified by **shape + inner glyph + border style + uppercase kind label** (`NODE_KIND_LABELS`). Colour only reinforces meaning and never serves as the sole indicator.

| `GraphNodeKind` | Shape | Inner Glyph | Border & Extra Visual Cues | Column (`COLUMN_X`) |
|---|---|---|---|---:|
| `investigation` | Dossier/folder tab | Folder outline | Solid `--border`; case label | `0` |
| `identity` | Circle | Person silhouette | Solid `--border`; actor label | `0` |
| `session` | Rounded rectangle | Terminal prompt (`>_`) | Solid `--border`; session label | `0` |
| `asset` | Square | Host stack | Solid `--border`; asset name/detail | `0` |
| `event` | Circle | Filled dot (`observed`), derived arrow (`inferred`), plus (`predicted`) | Solid `--evidence-observed` / `--evidence-inferred` or **dashed** `--evidence-predicted`; always embeds `EvidenceBadge` | `340` |
| `sensor` | Hexagon | Radar waves + center dot | Solid `--border`; displays written `SensorHealthStatus` (`Healthy`, `Degraded`, `Down`, `Unknown`) | `700` |
| `policy` | Diamond | Shield | Solid `--border`; policy name | `1040` |
| `action` | Octagon | Bolt | Border/glyph reflects `ExecutionStatus` (`--action-success`, `--action-failed`, dashed `--action-uncertain`, `--action-rejected`) + written status | `1040` |

### Event Evidence Semantics Inside Nodes
- **Observed:** solid border + filled-dot glyph + `EvidenceBadge` (`"Observed"`).
- **Inferred:** solid border + derived-from arrow glyph + `EvidenceBadge` (`"Inferred"`), linked to supporting evidence via `DERIVED_FROM`.
- **Predicted:** **dashed** border (`border-style: dashed`) + plus glyph + italic `EvidenceBadge` (`"Predicted (model output)"`). Never styled like observed evidence.

---

## 2. Edge Types & Visual Encoding

Every relationship from `crates/phantom-domain/src/investigation.rs` (`Relation`) is rendered with deterministic line style, arrowhead (`MarkerType`), label, and certainty cue in `edgeVisualSpec()` (`mapping.ts`):

| `Relation` | Line Style | Arrowhead | Stroke Token | Label / Certainty Cue |
|---|---|---|---|---|
| `OBSERVED_BY` | Solid (`1.5px`) | Closed (`ArrowClosed`) | `--border` | `OBSERVED BY` (direct sensor observation) |
| `INTERACTED_WITH` | Solid (`1.5px`) | Closed (`ArrowClosed`) | `--border` | `INTERACTED WITH` |
| `ASSOCIATED_WITH` | Solid (`1.5px`) | Closed (`ArrowClosed`) | `--border` | `ASSOCIATED WITH` |
| `BELONGS_TO` | Solid (`1.5px`) | Closed (`ArrowClosed`) | `--border` | `BELONGS TO` |
| `DERIVED_FROM` | Solid (`1.8px`) | Closed (`ArrowClosed`) | `--evidence-inferred` | `DERIVED FROM` (rule-based inference) |
| `CORRELATED_WITH` (strong: `community_id`, `same_session`, `same_command`) | Solid (`2.0px`) | Closed (`ArrowClosed`) | `--evidence-correlated` | `<method> · <confidence>` (explicit identifier match) |
| `CORRELATED_WITH` (time-window: `time_window`, `destination_time_window`) | **Dashed** (`6 4`, `1.8px`) | **Open** (`Arrow`) | `--evidence-correlated` | `Time-window · <confidence>` (weaker temporal/address match; never presented as confirmed) |
| `PREDICTS` | **Dotted** (`3 3`, `1.8px`) | **Open** (`Arrow`) | `--evidence-predicted` | `PREDICTS (model) · <confidence>` (model possibility, never confirmed activity) |
| `TRIGGERED_POLICY` | Long-dash (`8 3`, `1.8px`) | Closed (`ArrowClosed`) | `--risk-high` | `TRIGGERED POLICY` |
| `ACTIONED_BY` | Thick solid (`2.2px`) | Closed (`ArrowClosed`) | `--action-success` | `ACTIONED BY` |

- Hovering an edge displays a compact detail readout (`edge-hover-hint`) with the relation, method, confidence, and source → target labels.
- Selecting an edge opens `CorrelationDetails` in `EvidenceDetails` with method, confidence word + number, limitations, and clickable supporting event buttons.
- Edge animation is always disabled (`animated: false`), respecting reduced-motion preferences.

---

## 3. Selection, Connected Highlighting & Synchronization

- Selection lives in URL query state (`useWorkspaceSelection.ts`): `?event=<id>` for events, `?node=<id>` for non-event nodes (`asset`, `identity`, `session`, `investigation`, `sensor`, `policy`, `action`), or `?edge=<id>` for links (mutually exclusive).
- Selecting an event node synchronizes **Timeline**, **Evidence Graph**, and **Evidence Details** (with provenance, quality flags, and MISP `EnrichmentNote` context).
- Selecting a non-event node highlights connected edges/nodes and opens `NodeDetails` in `EvidenceDetails` listing its connected events and links.
- Unrelated nodes and edges dim gently (`opacity: 0.45` on nodes, `0.35` on edges) while connected nodes/edges remain highlighted at full contrast.

---

## 4. Compact Legend

`GraphLegend.tsx` renders directly beneath the graph with all 8 node shapes and the 3 primary line styles (Confirmed/strong solid, Time-window dashed, Predicted dotted). Nodes and edges remain self-describing via text labels and glyphs even without consulting the legend.

---

## 5. Keyboard Accessibility & Screen-Reader Behaviour

### Interactive Canvas Controls (`EvidenceGraph.tsx`)
- **`Tab` / `Shift+Tab`:** Enters the graph toolbar (`Canvas` / `Accessible outline` toggle, `Clear selection (Esc)` when active) and moves into focusable React Flow nodes (`nodesFocusable`) and edges (`edgesFocusable`).
- **`ArrowUp` / `ArrowDown`:** Moves focus vertically across nodes within the current column (or across edges when an edge is focused).
- **`ArrowLeft` / `ArrowRight`:** Moves focus horizontally across columns (`Context` → `Events` → `Sensors` → `Controller` → `Edges`).
- **`Home` / `End`:** Jumps to the first node or last focusable item.
- **`Enter` / `Space`:** Selects the focused node or edge, updating URL state and `EvidenceDetails`.
- **`Escape`:** Clears the active graph selection (`onClearSelection`) and announces `"Graph selection cleared."`.
- **Visible focus indicators:** `.graph-canvas .react-flow__node.selectable:focus-visible` and `.graph-canvas .react-flow__edge:focus-visible .react-flow__edge-path` apply explicit `2px` `--focus` outlines.

### Screen-Reader Behaviour & Accessible Alternative
- **Accessible names (`ariaLabel`):**
  - Nodes announce `<Kind>: <label>, [evidence type | sensor status | action status], <N> connected links`.
  - Edges announce `<RELATION>, [method], [confidence word + number], <certainty cue>, <N> supporting events`.
- **Live announcements:** A polite live region (`role="status"`, `aria-live="polite"`, `data-testid="graph-announcer"`) announces every selection change, clear action, and view-mode switch.
- **Accessible Outline fallback (`Accessible outline` toggle):** Switches the graph panel to native semantic HTML lists grouped by node kind and relationship list, exposing every node and edge as standard `<button>` controls without relying on canvas positioning.

---

## 6. Contrast & Motion Verification

- `npm run check:contrast` verifies WCAG 2.2 AA contrast (4.5:1 for text and tinted badges, 3:1 for borders, focus rings, and graph edge strokes against `--surface`) across both light and dark themes.
- `@media (prefers-reduced-motion: reduce)` in `frontend/src/index.css` disables transitions and animations.

---

## 7. Known Limitations

- **Columnar deterministic layout:** `mapping.ts` places nodes in four fixed columns (`0`, `340`, `700`, `1040`); very large graphs (>50 nodes) rely on pan/zoom or the **Accessible outline** view rather than force-directed layout (off-main-thread layout is deferred until measured latency justifies it per [Frontend guide](frontend-guide.md)).
- **Backend node timestamps:** `crates/phantom-correlation/src/graph.rs` does not emit `timestamp` on `GraphNode` yet; `mapping.ts` falls back to deterministic `id` sorting when `timestamp` is absent.
