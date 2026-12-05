# Sysmon: process and network telemetry

**Owner:** Amirtha · **Priority:** P2 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine), [§19 item 13](../PHANTOM_Complete_Architecture.md#19-open-decisions-and-assumptions)

Sysmon records process creation, process exit and network connections, with a `ProcessGuid` that follows each process for its whole life. In PHANTOM it covers synthetic hosts **other than** the BlackSpider honeypot, which already traces its own commands.

## Choose the host type first

| Scenario | Sysmon | Ingestion path |
|---|---|---|
| Linux lab hosts (default) | Sysmon for Linux | PHANTOM Sysmon adapter reads syslog |
| A Windows synthetic host | Sysmon for Windows | Wazuh agent reads the `Microsoft-Windows-Sysmon/Operational` channel; the Wazuh adapter ingests it, and Amirtha owns that mapping |

Never ingest the same Sysmon event through both paths.

If Sysmon runs on the same VM as the honeypot container, it also sees the honeypot's processes, because containers share the host kernel. Either run Sysmon only on separate lab VMs, or mark those events as copies of BlackSpider evidence so they are not counted twice (architecture §5.6).

## Deploy Sysmon for Linux

1. Add Microsoft's package repository for your distribution and install `sysmonforlinux`. *Verify* architecture support for the target host.
2. Write `/etc/sysmon/config.xml`. An empty `exclude` rule logs every event of that type; narrow it once you see the volume. Set `schemaversion` to the value your installed Sysmon reports (*verify*).
   ```xml
   <Sysmon schemaversion="<installed schema version>">
     <EventFiltering>
       <RuleGroup name="" groupRelation="or">
         <ProcessCreate onmatch="exclude"/>
       </RuleGroup>
       <RuleGroup name="" groupRelation="or">
         <ProcessTerminate onmatch="exclude"/>
       </RuleGroup>
       <RuleGroup name="" groupRelation="or">
         <NetworkConnect onmatch="exclude"/>
       </RuleGroup>
     </EventFiltering>
   </Sysmon>
   ```
3. Install with the config:
   ```bash
   sudo sysmon -accepteula -i /etc/sysmon/config.xml
   ```
4. Check it works: run `curl -m 3 https://example.com` on the host, then confirm a ProcessCreate (ID 1) and NetworkConnect (ID 3) event in syslog (`sysmonLogView` makes them readable).

## Transport & Adapter (`crates/phantom-sensor-sysmon`)

Because `phantom-ingestion::process_line` parses every tailed line as JSON before calling `Adapter::normalize`, raw Sysmon syslog+XML lines are wrapped into a JSON envelope by rsyslog on the lab VM (`sensors/sysmon/deploy/rsyslog-sysmon.conf`):

```json
{"timestamp":"2026-12-04T06:00:10+00:00","host":"lab-app-01","program":"sysmon","raw":"Dec  4 06:00:10 lab-app-01 sysmon: <Event>...</Event>"}
```

Configure `PHANTOM_SOURCES` with format `sysmon-json`:

```text
sysmon-lab-app-01=sysmon:sysmon-json:/var/log/phantom/sysmon.jsonl
```

Reference deployment config lives in `sensors/sysmon/deploy/config.xml` and `sensors/sysmon/deploy/rsyslog-sysmon.conf`.

| Event ID | PHANTOM `event_type` | Fields used |
|---:|---|---|
| 1 | `process_start` | `ProcessGuid`, `ProcessId`, `Image`, `CommandLine`, `User`, `ParentProcessGuid` |
| 3 | `network_connection` | `ProcessGuid`, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol` |
| 5 | `process_end` | `ProcessGuid`, `ProcessId`, `Image` |

- Reads lines from `sysmon` / `sysmonforlinux` (both RFC 3164 and RFC 5424 syslog prefixes, plus standalone `<Event>` XML); non-Sysmon messages return `Ok(vec![])`.
- Parses `<Event>` XML with `quick-xml` (supporting UTF-8 BOM, XML declarations, CDATA, and XML entities), never regex.
- Extracts executable basenames across both POSIX `/` and Windows `\` separators.
- Validates `EventID`, `Computer`, `EventRecordID`, `UtcTime` (assumed UTC per Sysmon spec, or `TimeCreated/@SystemTime`), `ProcessId` (`i64`), and `IpAddr`/`u16` ports on Event ID 3; unmapped Event IDs and malformed records are quarantined.
- `ProcessGuid` → `process.guid`; `ParentProcessGuid` goes in `data.parent_process_guid` so the UI can draw a process tree.
- Dedup key: `dedup_key(SensorKind::Sysmon, &[Computer, EventRecordID])`.
- Health: `observe_health` reports latest Sysmon record timestamp and host (`Computer`); liveness/staleness is tracked by `phantom-worker`.
- Fixtures (`tests/fixtures/sysmon/`): `sysmon.jsonl` (IDs 1, 3, 5 + non-Sysmon line), `duplicate.jsonl`, and `malformed.jsonl`.
