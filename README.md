# Phantom

**Phantom gives every intruder their own fake network, follows them through it, and blocks them from the real one.**

Clash of Commits 2026, PS-CYB-03: "Build a Living Hacker Trap (Smart Decoy System)"

> **Status: planning.** Only the documents exist. No Phantom code has been written yet.

## How it works

1. An attacker guesses an SSH password and lands in Blackspider, a fake Linux server in its own container.
2. That login blocks their IP from the real shop.
3. They find a file of fake passwords made only for them.
4. Opening the file makes Phantom start a fake intranet site.
5. They log in there and find a fake shop key.
6. They switch to a new IP and use the key. Phantom recognizes them and blocks the new IP.
7. One click destroys their decoys and cuts off every linked IP.

## Documents

| Read | For |
| --- | --- |
| [SPEC.md](docs/SPEC.md) | What we build, the rules and the limits. **Everyone reads this first.** |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Parts, networks and API formats |
| [BUILD_PLAN.md](docs/BUILD_PLAN.md) | Tasks for M1 to M4, schedule, checkpoints and tests |
| [COMPONENTS.md](docs/COMPONENTS.md) | Data tables, trap lifecycle, pages and settings |
| [BLACKSPIDER.md](docs/BLACKSPIDER.md) | The SSH decoy: what we reuse, change and must not do |
| [SECURITY.md](docs/SECURITY.md) | Threats, lab rules and emergency stop |
| [PITCH.md](docs/PITCH.md) | Demo, commands, slides and judge questions |

| Member | Read after SPEC.md |
| --- | --- |
| M1 Gate | ARCHITECTURE, COMPONENTS (lifecycle, gate), SECURITY |
| M2 Brain | ARCHITECTURE, COMPONENTS (data, bait), BLACKSPIDER |
| M3 Decoys | BLACKSPIDER, SECURITY, COMPONENTS (shop, intranet) |
| M4 Dashboard | COMPONENTS (dashboard), ARCHITECTURE (contracts), PITCH |

## What existed before the event

[Blackspider](https://github.com/Mr-IR0k-oo1/Blackspider) (MIT), our SSH honeypot, at commit `902bb39`. These planning documents were also written before the event, on 3 Dec 2026.

## Safety

The SSH decoy runs intruder commands for real. Read [SECURITY.md](docs/SECURITY.md) before starting anything.

## To add during the event

- [ ] Team name and members
- [ ] Setup and run steps, tested on a second laptop
- [ ] Screenshot and demo video link
- [ ] Measured results
- [ ] License
- [ ] Remove the "Status: planning" note
