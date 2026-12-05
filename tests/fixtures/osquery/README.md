# osquery fixtures

**Provenance: synthetic, not recorded.** No live Linux VM with `osqueryd` / `osqueryi`
was available when these fixtures were authored. They follow the Linux osquery 5.x
`osqueryd.results.log` differential (`action` + `columns`) and snapshot (`snapshot`)
JSON formats and use documentation/lab-subnet addresses only.

Replace or supplement these with recorded lines captured from the real lab VM before
marking live-host validation complete.

| File | Case |
|---|---|
| `listening-ports.jsonl` | Differential `added` and `removed` `listening_ports` results |
| `processes-snapshot.jsonl` | `processes` snapshot with multiple rows |
| `iptables-rules.jsonl` | `iptables` snapshot including CIDR addresses |
| `iptables-unsupported.jsonl` | Unavailable `iptables` table error on nftables host (quarantined by adapter) |
| `empty-snapshot.jsonl` | Valid empty snapshot (`snapshot: []` -> zero events) |
| `failed-query.jsonl` | Non-zero query status / execution error lines (quarantined by adapter) |
| `malformed.jsonl` | Broken JSON, non-object, missing `unixTime` / `hostIdentifier`, invalid action/pid |
| `duplicate.jsonl` | Exact duplicate differential line verifying deterministic `dedup_key` |
| `verification-results.json` | Synthetic controller verification observations (verified, failed, empty/nftables, unsupported error, decoy listening/process) |
