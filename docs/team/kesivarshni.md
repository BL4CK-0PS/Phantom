# Kesivarshni: UI, osquery, Falco

Source: [architecture §21.2](../PHANTOM_Complete_Architecture.md#212-tasks-by-member-and-phase). Guides: [UI design system](../frontend/ui-design-system.md), [osquery](../sensors/osquery.md), [Falco](../sensors/falco.md).

## P0: how evidence looks

- [ ] Wireframes for the five screens, investigation workspace first.
- [ ] Tokens in the Tailwind theme; contrast checked in light and dark.
- [ ] Components with documented props, shown on a gallery page.
- [ ] Evidence encoding: observed, inferred, predicted and correlated differ by more than color; risk and confidence never merged.
- [ ] **Done when:** Amirtha uses the components without restyling them.

## P1

- [ ] Graph visual language for every node and edge type.
- [ ] Keyboard and screen-reader accessibility across the workspace.

## P2: host state and runtime

- [ ] osquery on the lab VM; scheduled queries; check whether the `iptables` table works on this host (config and compatibility check added in `sensors/osquery/`; Python config tests pass; live lab VM `osqueryd` and `iptables` check pending).
- [ ] Verification queries for the controller; hand them to Kishanth (`phantom-sensor-osquery::verify` implemented, registered in `phantom-worker`, and verified with Linux CI tests & Clippy; live `osqueryi` execution on lab VM pending).
- [ ] osquery adapter and fixtures (`phantom-sensor-osquery`, synthetic `tests/fixtures/osquery/`, and worker `osquery-results` source verified with Linux CI tests & Clippy; live `osqueryd` capture pending).
- [ ] Falco with JSON file output, no responses, honeypot shell exception (config, rules, and static Python validator implemented & verified in `sensors/falco/`; live lab VM deployment and container shell test pending).
- [ ] Falco adapter and fixtures (`phantom-sensor-falco`, synthetic `tests/fixtures/falco/`, and worker `falco-json` source wiring implemented; crate tests & Clippy pass on Linux CI `4025e3c`; `phantom-worker` CI build blocked on upstream `phantom-sensor-zeek` `33b0109`; live capture pending).
- [ ] **Done when:** controller verification uses osquery results, and a shell in a non-honeypot container appears in PHANTOM.

## P3

- [ ] Demo polish, report layout, metrics view.
