# PHANTOM UI Design System & Component Handoff

**Owner:** Kesivarshni · **Consumer:** Amirtha · **References:** [UI design system](ui-design-system.md), [Frontend guide](frontend-guide.md), [API reference](../reference/api.md)

This document describes the completed P0–P3 UI design tokens, themes, stateless components, five-screen wireframes/polish, and integration points for wiring `src/api/` to `phantom-api`.

---

## 1. Design Tokens & Contrast

Tokens are defined as CSS variables on `:root` (light theme) and `[data-theme='dark']` (dark theme) in `frontend/src/index.css` and mapped into Tailwind v4 `@theme inline` tokens (`--color-*`).

| Token group | CSS variables | Purpose |
|---|---|---|
| Surfaces & text | `--surface`, `--surface-raised`, `--surface-inset`, `--border`, `--border-subtle`, `--text`, `--text-muted`, `--focus` | Backgrounds, panels, borders, primary/secondary text, `:focus-visible` outlines |
| Evidence | `--evidence-observed`, `--evidence-inferred`, `--evidence-predicted`, `--evidence-correlated` | Distinct cues for evidence kinds and correlation links |
| Context | `--context` | Visually secondary MISP enrichment context |
| Risk | `--risk-low`, `--risk-medium`, `--risk-high`, `--risk-critical` | Deterministic risk severity levels |
| Confidence | `--confidence` | Single-hue confidence bar/readout (never merged with risk) |
| Sensor status | `--sensor-ok`, `--sensor-degraded`, `--sensor-down` | Sensor health chips (`unknown` uses `--text-muted`) |
| Action status | `--action-success`, `--action-failed`, `--action-uncertain`, `--action-rejected` | Bounded controller execution states (`pending`/`executing` use `--text-muted`/`--border`) |

Verify WCAG 2.2 AA contrast (4.5:1 text including 12% badge tints, 3:1 UI borders/focus rings) across both themes at any time with:

```powershell
cd frontend
npm run check:contrast
```

---

## 2. Theme Usage & Accessibility

- **Theme persistence & zero-flash boot:** `frontend/index.html` sets `document.documentElement.dataset.theme` before first paint using `localStorage` (`phantom-theme`) or `prefers-color-scheme`. `frontend/src/app/useTheme.ts` exposes `{ theme, toggleTheme }`.
- **Reduced motion:** `frontend/src/index.css` globally honours `@media (prefers-reduced-motion: reduce)` by reducing animations/transitions to `0.01ms`.
- **Keyboard & screen readers:**
  - All interactive controls (`EventCard`, `RiskPanel` evidence buttons, `EvidenceDetails` links, navigation links, theme toggle) are native `<button>`/`<a>` elements with `:focus-visible` outlines.
  - Graph nodes and edges use React Flow focusable wrappers with explicit `focus-visible` outlines and `Enter`/`Space` handling in `EvidenceGraph.tsx` (no nested interactive buttons).
  - Badges and chips include `.sr-only` prefixes (`Evidence type:`, `Correlated evidence, method:`, `Risk level:`, `Sensor status:`, `Action status:`, `Quality flag:`).

---

## 3. Reusable Components (`frontend/src/components/`)

All components are **stateless and presentational** — they perform no data fetching and mutate no global state.

| Component | File | Props |
|---|---|---|
| `EvidenceBadge` | `src/components/EvidenceBadge.tsx` | `kind: EvidenceType` (`'observed' \| 'inferred' \| 'predicted'`) |
| `EventCard` | `src/components/EventCard.tsx` | `event: PhantomEvent`, `selected?: boolean`, `onSelect: (eventId: string) => void` |
| `ProvenanceBlock` | `src/components/ProvenanceBlock.tsx` | `sensor: SensorKind`, `sensorId: string`, `adapterVersion: string`, `rawEventRef: string`, `sourceFile?: string`, `sourceOffset?: number` |
| `QualityFlag` | `src/components/QualityFlag.tsx` | `flags: QualityFlagItem[]` (via `qualityFlagItems(event.quality)`) |
| `SensorHealthChip` | `src/components/SensorHealthChip.tsx` | `status: SensorHealthStatus` (`'ok' \| 'degraded' \| 'down' \| 'unknown'`), `lastSeen?: string` |
| `RiskPanel` | `src/components/RiskPanel.tsx` | `score: number \| null`, `level: RiskLevel \| null`, `rules: RiskRuleContribution[]`, `assessedAt?: string`, `rulesVersion?: string`, `onSelectEvidence?: (eventId: string) => void` |
| `ConfidenceIndicator` | `src/components/ConfidenceIndicator.tsx` | `value: number \| null`, `tier?: ConfidenceTier \| null`, `factors?: string[]`, `headingId?: string` |
| `EnrichmentNote` | `src/components/EnrichmentNote.tsx` | `provider: string`, `mispEventIds: string[]`, `tags: string[]`, `lookedUpAt: string` |
| `ActionStatus` | `src/components/ActionStatus.tsx` | `status: ExecutionStatus` (`'pending' \| 'rejected' \| 'executing' \| 'success' \| 'failed' \| 'uncertain'`), `verifiedAt?: string` |
| `CommandText` | `src/components/CommandText.tsx` | `text: string` (renders plain escaped text with visible control-character glyphs & `.sr-only` names) |
| `CorrelationBadge` | `src/components/CorrelationBadge.tsx` | `method: string`, `confidence: number` |
| `Panel` | `src/components/Panel.tsx` | `title: string`, `headingId: string`, `action?: ReactNode`, `children: ReactNode`, `className?: string`, `scroll?: boolean` |
| `EmptyState` | `src/components/EmptyState.tsx` | `title: string`, `children: ReactNode` |
| `LoadingState` | `src/components/LoadingState.tsx` | `label: string` |

---

## 4. Screen Wireframes & Component Gallery Routes

Current URL view switching is managed by `useWorkspaceSelection.ts` (`?view=<name>`):

| View | URL | Component |
|---|---|---|
| Operations Dashboard | `?view=dashboard` | `src/features/dashboard/DashboardScreen.tsx` |
| Investigation Workspace *(default)* | `?` (plus `?event=evt_…` or `?edge=lnk_…`) | `src/features/investigation/InvestigationWorkspace.tsx` |
| Deception Environment | `?view=environment` | `src/features/environment/EnvironmentScreen.tsx` |
| Adaptive Controller | `?view=controller` | `src/features/controller/ControllerScreen.tsx` |
| Intelligence & Reporting | `?view=reports` | `src/features/reports/ReportsScreen.tsx` |
| Component Gallery | `?view=gallery` | `src/app/gallery/ComponentGallery.tsx` |

---

## 5. Evidence Visual Rules

- **Never rely on colour alone:**
  - **Observed:** solid border + filled dot glyph + `"Observed"` label + sensor attribution.
  - **Inferred:** solid border + derived-from glyph + `"Inferred"` label + clickable links to supporting evidence.
  - **Predicted:** dashed border + italic `"Predicted (model output)"` label + explicit warning (`"Model output — not an observed fact."`).
  - **Correlated links:** solid line/border for strong methods (`community_id`, `same_session`, `same_command`), dashed line/border for `time_window` matches, always displaying method + confidence tier & value.
- **Risk and confidence stay separate:** Use `RiskPanel` and `ConfidenceIndicator` as separate displays; never combine them into a single gauge or composite score.
- **MISP enrichment is context only:** Render in `EnrichmentNote` with dashed context border and secondary styling; never alter an event's `evidenceType`.
- **Untrusted telemetry:** Always render attacker-controlled strings (`command`, usernames, paths, DNS names) through React text nodes or `CommandText`; never use `dangerouslySetInnerHTML`.

---

## 6. Screen Props & Integration Instructions for Amirtha

1. **Create `src/api/` client & TanStack Query hooks** matching `crates/phantom-api-contracts/src/dto.rs` (remember `credentials: 'include'` and `x-phantom-csrf: 1` on every `POST`).
2. **Translate snake_case DTOs to `src/lib/types.ts` camelCase view models inside `src/api/`:**
   - Pass mapped props and `status?: 'ready' | 'loading' | 'error'` / `errorMessage` directly to `DashboardScreen` (optionally passing full `investigations?: InvestigationSummaryItem[]` alongside `overview`), `InvestigationWorkspace`, `EnvironmentScreen`, `ControllerScreen`, and `ReportsScreen` (optionally passing scoped `executions?: PolicyExecutionItem[]` for action verification reporting).
   - Map `RiskAssessment` (`crates/phantom-domain/src/risk.rs`): `contributions[].rule_id` → `ruleId`, `description` → `rule`, `event_ids` → `evidenceIds`, `confidence_tier` → `confidenceTier`, `confidence_factors` → `confidenceFactors`, `rules_version` → `rulesVersion`.
   - Map `SensorSummary` / `SensorHealthRecord` (`dto.rs`) `status` (`ok | degraded | down | unknown`) directly into `SensorHealthChip`.
   - Map `PolicyExecution` (`policy.rs`) `status` (`pending | rejected | executing | success | failed | uncertain`) directly into `ActionStatus`.
3. **Replace fixture shells (`InvestigationPreview.tsx` & `previewScreens.ts`)** with route containers powered by TanStack Query + WebSocket `seq`-based query invalidation. Keep `previewScenario.ts` and `previewScreens.ts` for unit/component tests and `?view=gallery`.

---

## 7. Completed Integration & Remaining Hardware Dependencies

- **Live API & WebSocket container:** [LiveApiViews.tsx](../../frontend/src/app/LiveApiViews.tsx) wires `apiClient` + TanStack Query hooks (`src/api/queries.ts`) + `PhantomNotificationSocket` (`src/lib/ws.ts`) across all five screens, with CSRF `POST /auth/login` authentication and explicit fallback buttons to `?mode=preview` when `/api/v1/me` is unreachable.
- **MSW & Preview modes:** `?mocks=1` (or `VITE_USE_MOCKS=true`) enables Mock Service Worker handlers (`src/api/mocks/handlers.ts`), while `?mode=preview` loads explicit static fixtures (`previewScenario.ts` / `previewScreens.ts`) — both visibly labeled in the header.
- **Backend `/reports` endpoint:** `GET /api/v1/reports` is implemented in [routes.rs](../../apps/phantom-api/src/routes.rs) returning `InvestigationReport` (`epistemic_counts`, `summary_claims`, `events`, `graph`, `risk`, `enrichments`, `executions`, `sensors`, `quarantined_last_24h`), consumed by `ReportsScreen` with Markdown and JSON export.
- **Desktop graph framing:** `InvestigationWorkspace.tsx`, `Panel.tsx`, and `EvidenceGraph.tsx` bound the desktop Evidence Graph panel to viewport height (`lg:h-[calc(100vh-11rem)]`) with `ResizeObserver` `fitView`, keeping all 20 nodes above the fold at `1280x800` and `390x844`.
- **Graph node timestamps:** `GraphNode` in `crates/phantom-correlation/src/graph.rs` omits `timestamp`; `mapping.ts` handles missing `timestamp` by falling back to deterministic `id` ordering.
- **Live lab VM & PostgreSQL CI:** Runtime checks against `osqueryd`, `falco`, `zeek`, `sysmon` require the Linux lab VM; PostgreSQL 17 integration tests (`PHANTOM_TEST_DATABASE_URL`) are configured in `.github/workflows/ci-linux.yml`.
