# Phantom

**Make the suspicious visible. Make the evidence connected.**

Phantom gives intruders a fake company to break into, watches them with ten security tools, and connects everything they do into one explainable, evidence-backed investigation.

Clash of Commits 2026, PS-CYB-03: "Build a Living Hacker Trap (Smart Decoy System)"

> **Status: planning.** Only the documents exist. No Phantom code has been written yet.

## How it works

1. An attacker logs in to BlackSpider, our SSH decoy, inside an isolated lab. Two firewalls keep them from reaching anything real.
2. BlackSpider records every command and outbound attempt; Suricata, Zeek, Wazuh, osquery, Sysmon, Falco and Arkime add network and host evidence.
3. Phantom normalizes and stores every observation with its provenance, then links related evidence into an investigation.
4. Analysts see a timeline, an evidence graph, and risk and confidence shown separately. Predictions are always labeled as predictions; MISP intelligence is shown as context.
5. A bounded controller can make predefined, lab-only changes, each verified and audited.

## Documents

Start at [docs/README.md](docs/README.md): reading order by role, the document map and the sensor guides. The design itself is [docs/PHANTOM_Complete_Architecture.md](docs/PHANTOM_Complete_Architecture.md); the pitch is [docs/pitch-script.md](docs/pitch-script.md).

## Team

| Member | Owns |
| --- | --- |
| Kishanth | BlackSpider, core backend (proposed) |
| Dharshan | Wazuh, Suricata, UFW, MISP, Arkime |
| Amirtha | Frontend, Zeek, Sysmon |
| Kesivarshni | UI, osquery, Falco |

## What existed before the event

[Blackspider](https://github.com/Mr-IR0k-oo1/Blackspider) (MIT), our SSH honeypot, at commit `902bb39`. These planning documents were also written before the event, on 3–4 Dec 2026.

## Safety

The SSH decoy runs intruder commands for real. Read the [BlackSpider guide](docs/sensors/blackspider.md) and [UFW guide](docs/sensors/ufw.md), and pass the [isolation tests](docs/operations/testing.md#isolation-tests), before exposing anything.

## To add during the event

- [ ] Team name
- [ ] Setup and run steps, tested on a second laptop
- [ ] Screenshot and demo video link
- [ ] Measured results, including the Raspberry Pi and BeagleBone Black benchmark
- [x] License
- [ ] Remove the "Status: planning" note

## License

Licensed under the [MIT License](LICENSE).
