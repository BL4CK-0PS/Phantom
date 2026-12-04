# Amirtha: frontend, Zeek, Sysmon

Source: [architecture §21.2](../PHANTOM_Complete_Architecture.md#212-tasks-by-member-and-phase). Guides: [frontend](../frontend/frontend-guide.md), [API](../reference/api.md), [Zeek](../sensors/zeek.md), [Sysmon](../sensors/sysmon.md).

## P0: the app shows real evidence

- [ ] Scaffold React + TypeScript (Vite), routing, typed API client against mocks.
- [ ] Investigation timeline, provenance panel, sensor health view.
- [ ] **Done when:** a real BlackSpider event is visible with its provenance.

## P1: graph and live updates

- [ ] Investigation graph (React Flow) sharing selection with the timeline and evidence panel through the URL.
- [ ] WebSocket updates with `seq`-based resume.
- [ ] Zeek on `br-honeynet` with JSON logs and Community ID; Zeek adapter and fixtures.
- [ ] **Done when:** selecting in one view selects in all; a reconnect loses nothing; Zeek and Suricata records of one flow link.

## P2

- [ ] Decide Linux vs Windows Sysmon with the team (architecture §19 item 13).
- [ ] Sysmon on non-honeypot lab hosts; Sysmon adapter and fixtures.
- [ ] Firewall-state view, MISP enrichment display, controller and audit screens.

## P3

- [ ] "Open in Arkime" links; reports and export.
