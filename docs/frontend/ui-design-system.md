# UI design system

**Owner:** Kesivarshni · **Consumer:** Amirtha · **Architecture:** [§6.2](../PHANTOM_Complete_Architecture.md#62-evidence-semantics), [§10](../PHANTOM_Complete_Architecture.md#10-frontend-architecture)

What the analyst sees and how it reads. The goal is that an analyst can never mistake a guess for a fact, or context for evidence.

## Principles

1. Evidence first. The investigation workspace is the main screen; build it before decorative dashboards.
2. The four kinds of evidence (observed, correlated, inferred, predicted) look different **without relying on color**.
3. Risk and confidence are two separate displays, never one gauge.
4. Sensor claims are labeled as sensor claims ("Suricata rule: …").
5. Context (MISP) is visually secondary to evidence.
6. Degraded or missing evidence is visible, not hidden.

## Tokens

Define tokens as CSS variables in the Tailwind theme. Pick the values, then check every text pair for WCAG 2.2 AA contrast (4.5:1 for text, 3:1 for UI parts and graphics) in both light and dark themes.

| Token group | Tokens |
|---|---|
| Evidence | `evidence-observed`, `evidence-inferred`, `evidence-predicted`, `evidence-correlated` |
| Context | `context` (MISP enrichment) |
| Risk | `risk-low`, `risk-medium`, `risk-high`, `risk-critical` |
| Confidence | `confidence` (one hue; strength is shown by the label, not by color) |
| Sensor status | `sensor-ok`, `sensor-degraded`, `sensor-down` |
| Action status | `action-success`, `action-failed`, `action-uncertain`, `action-rejected` |
| Surfaces and text | `surface`, `surface-raised`, `border`, `text`, `text-muted` |

## Evidence encoding

| Kind | Shape cue | Label | Extra |
|---|---|---|---|
| Observed | Solid border, filled dot | "Observed" | Sensor name always shown |
| Inferred | Solid border, derived-from icon | "Inferred" | Links to the evidence it came from |
| Predicted | **Dashed** border, italic label | "Predicted (model output)" | Never placed in the observed list without the badge |
| Correlated (edges) | Solid line for strong methods (session, Community ID); dashed for time-window matches | Method name | Confidence shown as a word and a number |

Confidence words can reuse BlackSpider's tiers: Tentative (< 0.70), Moderate (0.70–0.85), High (≥ 0.85).

## Components

Stateless components with documented props; Amirtha wires them to data.

| Component | Props |
|---|---|
| `EvidenceBadge` | `kind` |
| `EventCard` | `event`, `selected`, `onSelect` |
| `ProvenanceBlock` | `sensor`, `sensorId`, `adapterVersion`, `rawEventRef`, `sourceFile`, `sourceOffset` |
| `QualityFlag` | `flags` |
| `SensorHealthChip` | `status`, `lastSeen` |
| `RiskPanel` | `score`, `level`, `rules` (rule → evidence IDs) |
| `ConfidenceIndicator` | `value`, `tier` |
| `EnrichmentNote` | `provider`, `mispEventIds`, `tags`, `lookedUpAt` |
| `ActionStatus` | `status`, `verifiedAt` |
| `CommandText` | `text` (monospace, escaped, control characters shown) |

Show every component on a gallery page in the app so the team can review states without running a scenario.

## Graph visual language

| Node type | Shape |
|---|---|
| Event | Circle, with the evidence encoding above |
| Asset | Square |
| Identity | Person icon |
| Session | Rounded rectangle |
| Sensor | Hexagon |
| Policy | Diamond |
| Action | Octagon, colored by action status |

Edges carry the relation name (`OBSERVED_BY`, `CORRELATED_WITH`, …) on hover and the method and confidence on selection. Shape plus label always identify a node; color only reinforces.

## Investigation workspace layout

Timeline on the left, graph in the center, evidence panel on the right. Selecting anything in one updates the other two.

## Accessibility

- Every interactive element, including graph nodes, is reachable by keyboard with a visible focus ring.
- Badges and icons have text labels for screen readers.
- Respect reduced-motion settings in graph animations.
