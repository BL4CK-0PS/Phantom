# Kesivarshni: UI, osquery, Falco

Source: [architecture §21.2](../PHANTOM_Complete_Architecture.md#212-tasks-by-member-and-phase). Guides: [UI design system](../frontend/ui-design-system.md), [osquery](../sensors/osquery.md), [Falco](../sensors/falco.md).

## P0: how evidence looks

- [x] Wireframes for the five screens, investigation workspace first.
- [x] Tokens in the Tailwind theme; contrast checked in light and dark (`npm run check:contrast`: 98/98 pass).
- [x] Components with documented props, shown on a gallery page (`?view=gallery`).
- [x] Evidence encoding: observed, inferred, predicted and correlated differ by more than color; risk and confidence never merged.
- [x] **Done when:** Amirtha uses the components without restyling them (`LiveApiViews.tsx` consumes them cleanly).

## P1

- [x] Graph visual language for every node and edge type (`EvidenceGraph.tsx` + desktop/mobile framing verified in browser).
- [x] Keyboard and screen-reader accessibility across the workspace (`AccessibleGraphOutline`, `Tab`/Arrows/`Enter`/`Space`/`Esc`, ARIA live announcer).

## P2: host state and runtime

- [ ] osquery on the lab VM; scheduled queries; check whether the `iptables` table works on this host (config and compatibility check added in `sensors/osquery/`; Python config tests pass; live lab VM `osqueryd` and `iptables` check pending hardware access).
- [ ] Verification queries for the controller; hand them to Kishanth (`phantom-sensor-osquery::verify` implemented, registered in `phantom-worker`, and verified with offline Rust tests & Clippy; live `osqueryi` execution on lab VM pending).
- [ ] osquery adapter and fixtures (`phantom-sensor-osquery`, synthetic `tests/fixtures/osquery/`, and worker `osquery-results` source verified with offline Rust tests & Clippy; live `osqueryd` capture pending).
- [ ] Falco with JSON file output, no responses, honeypot shell exception (config, rules, and static Python validator implemented & verified in `sensors/falco/`; live lab VM deployment and container shell test pending).
- [ ] Falco adapter and fixtures (`phantom-sensor-falco`, synthetic `tests/fixtures/falco/`, and worker `falco-json` source wiring verified in Linux CI; live container capture pending).
- [ ] **Done when:** controller verification uses live `osqueryd`/`osqueryi` results on the lab VM, and a shell in a non-honeypot container appears in PHANTOM.

## P3

- [x] Demo polish, report layout, metrics view, `GET /api/v1/reports`, and live API/WebSocket wiring (frontend Vitest/lint/contrast/build and browser verification passed; Rust/PostgreSQL CI validation added in `.github/workflows/ci-linux.yml` pending remote CI observation).
