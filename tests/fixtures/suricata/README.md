# Suricata fixtures

| File | Provenance |
|---|---|
| `demo-eve.jsonl` | **Recorded from real Suricata** (version in `RECORDED_WITH.txt`) by `sensors/suricata/tests/validate-config.sh --record-fixtures`, replaying the **synthetic** pcap from `sensors/suricata/tests/make_demo_pcap.py` with PHANTOM's `phantom.yaml` and `phantom-local.rules`. Real EVE output; synthetic traffic, documentation addresses. The `stats` line carries the wall-clock time of the replay, and `stats.capture` is absent because pcap mode has no kernel capture. |
| `malformed.jsonl` | Hand-written: broken JSON, non-object, missing/invalid fields |
| `unsupported.jsonl` | Hand-written: an EVE type PHANTOM does not enable (`fileinfo`) |
| `stats-drops.jsonl` | Hand-written from the `stats` shape with `capture.kernel_drops` > 0 (live-capture form) |

Before calling the adapter `verified`, add lines recorded from the lab bridge
during a simulator session (testing.md, "Fixture conventions").
