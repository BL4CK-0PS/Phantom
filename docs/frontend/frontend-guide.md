# Frontend guide

**Owner:** Amirtha · **Design partner:** Kesivarshni · **Architecture:** [§10](../PHANTOM_Complete_Architecture.md#10-frontend-architecture)

How the analyst app is built: structure, data flow and the rules that keep evidence honest on screen. Visual rules are in the [UI design system](ui-design-system.md); endpoints in the [API reference](../reference/api.md).

## Stack

| Concern | Choice |
|---|---|
| Language and framework | React + TypeScript, built with Vite |
| Styling | Tailwind CSS, using Kesivarshni's tokens |
| Server state | TanStack Query |
| Routing | One router, chosen once (React Router or TanStack Router) |
| Graph | React Flow (`@xyflow/react`) |
| API mocks | Mock Service Worker, until `phantom-api` is live |
| Tests | Vitest + React Testing Library; Playwright for the demo flow |

Check each package's current release and maintenance status before adding it. Don't pin versions from memory.

## Structure

```text
frontend/src/
├── app/            routes, providers, layout
├── api/            typed client and query hooks, matching phantom-api-contracts
├── features/
│   ├── dashboard/
│   ├── investigation/   timeline, graph, evidence panel, risk panel
│   ├── environment/     assets, decoys, firewall state
│   ├── controller/      policies, executions, audit
│   └── reports/
├── components/     Kesivarshni's presentational components (no data fetching)
└── lib/            WebSocket client, formatting helpers
```

## Data flow

1. **REST is the source of truth.** Every screen loads its data through `api/` query hooks.
2. **WebSocket messages only invalidate.** On `investigation.updated`, invalidate that investigation's queries; never patch state from the message body.
3. **Resume after reconnect.** Keep the highest `seq` seen. Reconnect to `/api/v1/ws?after_seq=<seq>`: the server replays what you missed, then sends live messages. On close code 1013, reconnect the same way.

## Shared selection

The selected investigation and event live in the URL: `/investigations/:id?event=evt_…`. The timeline, graph and evidence panel all read from and write to that one place, so they can never disagree (architecture §10.2).

## Rendering rules

- **Attacker text is hostile input.** Commands, usernames, paths and DNS names come from attackers. Render them as text only; never use `dangerouslySetInnerHTML` or build HTML strings from telemetry. Show control characters visibly.
- **Evidence type is always visible.** Every event uses `EvidenceBadge`. A `predicted` event never renders in the observed style.
- **Risk and confidence stay apart.** Use `RiskPanel` and `ConfidenceIndicator` separately; never compute a combined number in the UI.
- **Enrichment is context.** MISP data goes in `EnrichmentNote`, visually secondary to the evidence.
- **Degraded evidence is shown.** Display `quality` flags (truncated trace, capture drops) on the event.
- **Graph edges explain themselves.** Each edge shows its method and confidence, and clicking it lists the supporting events.

## Authentication

- The session is an `HttpOnly` cookie set by the API. Send requests with `credentials: 'include'`.
- Never store tokens in `localStorage` or `sessionStorage`.
- On `401`, route to login. Send `x-phantom-csrf: 1` on every `POST` (login included) and `credentials: "include"` on every request.
- Until the API is running, build against the JSON examples in `crates/phantom-api-contracts/mocks/`.

## Performance

- Virtualize long timelines.
- Lay out large graphs off the main thread if they stutter, and measure before optimizing.

## Tests

- A unit test for every function with logic (mapping API data to graph nodes, formatting, resume handling).
- Component tests for the evidence-type, risk and confidence rules above.
- One Playwright test for the demo flow: open an investigation, select an event, see provenance.
