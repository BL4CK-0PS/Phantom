# Phantom: 24-hour build plan for four members

Features stop at hour 18. Code stops at hour 21. Hours count from the start of the build.

## Before the Raid starts

Write no code until the organizers confirm the rules. The two official pages checked on 3 Dec 2026 say nothing about them.

**Ask the organizers**

- [ ] Is code written before the event allowed? We want to use Blackspider, our own public MIT project, last pushed on 30 Nov 2026.
- [ ] Can we enter PS-CYB-03 if our Round 0 deck named something else?
- [ ] Are prepared documents like these allowed?
- [ ] Are AI coding tools and open-source libraries allowed?
- [ ] Is there internet at the venue, and may we use our own hotspot?
- [ ] What are the judging criteria, and when does judging happen?
- [ ] What must be submitted, where, and by when?

**Check your own material**

- [ ] Open the full PS-CYB-03 text and compare it with "Must build" in [SPEC.md](SPEC.md)
- [ ] Open the Round 0 deck and list everything it promised

**Prepare**

- [ ] Assign M1 to M4 to real names
- [ ] Install Rust, Node, Python and Git on all four laptops
- [ ] Install Docker on all four laptops and check that it starts. On this laptop it is installed but was not running on 3 Dec.
- [ ] Download base images and library caches, and build the Blackspider image, if the rules allow it
- [ ] Find out whether anyone has Blackspider's model files (`assets/` is empty in the repo)
- [ ] Pack chargers, an extension board, a display adapter and a hotspot

## Team

Each member owns their folders and is the only one who edits them without asking.

| Member | Owns | Skills | Folders | Backup |
| --- | --- | --- | --- | --- |
| M1 | Gate, starting and destroying decoys, final say on merges | Rust, networking, Docker | `gate/`, `brain/src/spawner/` | M2 |
| M2 | Events, intruders, planted credentials, rules | Rust, security | `brain/` | M1 |
| M3 | Blackspider, intranet decoy, shop, attacks, measurements | Python, Docker, some Rust | `blackspider/`, `decoys/`, `lab/` | M4 |
| M4 | Dashboard, slides, pitch | React, design | `dashboard/` | M3 |

Whoever wrote Blackspider should be M3 or M2.

## Schedule

| Hours | M1 Gate | M2 Brain | M3 Decoys | M4 Dashboard |
| --- | --- | --- | --- | --- |
| 0–1 | Agree on contracts | Agree on contracts | Agree on contracts. Image builds start. | Agree on contracts |
| 1–6 | Forward SSH to one fixed decoy, proxy the shop | Read decoy logs, store events, live stream | Blackspider image changes, attacker container, shop | Timeline on sample events |
| **6** | **Checkpoint A** | | | |
| 6–12 | One decoy set per intruder, block list | Intruders, planted credentials, rules, IP linking | Intranet decoy, attack script | Movement map, block list |
| **12** | **Checkpoint B** | | | |
| 12–15 | Start on demand, limits, cut | Sleep | Customer script, escape tests | Sleep |
| 15–18 | Sleep | Opened-file detection from system calls | Sleep | Cut and unblock buttons, slides |
| **18** | **Checkpoint C: features stop** | | | |
| 18–21 | Fix bugs | Fix bugs | Measure results | Backup video |
| **21** | **Checkpoint D: code stops** | | | |
| 21–24 | Rehearse, submit | Rehearse, submit | Rehearse, submit | Rehearse, submit |

One Rust developer is always awake. Sleep starts only after checkpoint B passes. Be ready to demo at any time after B, because judging times are not published.

### Checkpoints

| Checkpoint | Must be true | If it is not |
| --- | --- | --- |
| A, hour 6 | An attacker container logs in to Blackspider through the gate, and each command shows live on the dashboard. | All four fix it. Replace the live stream with polling if that is the blocker. |
| B, hour 12 | Logging in to the decoy blocks that IP from the shop. A planted key used from a second IP links and blocks it. | Drop everything in "Build if ahead". Use one shared intranet decoy. M1 and M2 pair until it works. |
| C, hour 18 | All seven demo steps run in order, twice, with only the reset script between runs. Every escape test passes. | Cut in this order: system call detection (match the command text instead), then on-demand start (start both decoys together). Never cut an escape test. |
| D, hour 21 | Results measured, backup video recorded, commit tagged. | Present from the last commit that passed checkpoint C. |

## Tasks

### M1: Gate and decoy lifecycle

- [ ] Forward SSH connections to the decoy the brain chooses
- [ ] Proxy the shop, and send only the hash of the API key to the brain
- [ ] Block list with a local copy, and closing of live connections
- [ ] Five trap networks, and the trap lifecycle in [COMPONENTS.md](COMPONENTS.md)
- [ ] Start an SSH decoy and its log reader in a free slot for each intruder
- [ ] Keep one decoy ready in advance, with a maximum of five traps
- [ ] Start the intranet decoy on demand
- [ ] Cut: close live connections, destroy containers and log volumes, free the slot
- [ ] Failure behavior from SPEC.md

### M2: Brain

- [ ] Read decoy output through Docker logs, with a line length limit
- [ ] Use Blackspider's `clean_event` to decode commands
- [ ] Store events in SQLite and stream them to the dashboard
- [ ] Intruder records, linked IPs and merging
- [ ] Create and register unique planted credentials
- [ ] All rules in SPEC.md, with a unit test for each
- [ ] Block expiry and allowlist
- [ ] Opened-file detection from system calls

### M3: Decoys, lab and measurements

- [ ] Blackspider changes listed in [BLACKSPIDER.md](BLACKSPIDER.md)
- [ ] Intranet decoy: login page, dashboard page, "Backups" page with the planted key. It writes events to its output as JSON lines.
- [ ] Real shop with a products page and an orders API
- [ ] Two attacker containers with different IPs, and one scripted attack
- [ ] Normal customer script
- [ ] Escape tests
- [ ] Start script, emergency stop command, and a reset script that restores the demo quickly

### M4: Dashboard and pitch

- [ ] Live timeline, built first against sample events
- [ ] Movement map: outside → SSH decoy → intranet decoy → shop
- [ ] Intruder page with linked IPs, commands and the rules that fired
- [ ] Block list with unblock, and the Cut button
- [ ] Show all intruder text as plain text, never as HTML
- [ ] Slides, demo script and backup video

### Working rules

- `main` always runs. Merge small changes at least every 3 hours.
- All four commit from their own accounts, starting in hour 1.
- Stuck for 30 minutes means ask your backup.
- No real data or real credentials anywhere.
- Run attacks only against our own lab containers.

## Testing and the numbers to show

These are targets. Put only measured results on the slides.

| Measure | Target | How |
| --- | --- | --- |
| Full attacks tracked from login to second IP | 10 of 10 | M3's attack script |
| Normal customers wrongly blocked | 0 of 20 | Customer script during the attacks |
| Time from decoy login to shop block | Under 1 second | Event timestamps |
| Time to a working SSH decoy | Under 3 seconds | Attack script, with one decoy ready in advance |

**Escape tests.** From inside an SSH decoy, each of these must fail:

- [ ] Reach the internet by IP address
- [ ] Look up an outside domain name
- [ ] Reach the brain, the shop, the dashboard or the laptop itself
- [ ] Reach another intruder's decoys
- [ ] Connect back through the gate
- [ ] Find a Docker socket or a host folder
- [ ] Go past the memory or process limit

**Other tests that must exist by checkpoint C:**

- [ ] Each rule: one case that fires and one that does not
- [ ] Two intruders never receive the same planted value
- [ ] A planted key never works on the shop
- [ ] A blocked IP loses live shop connections, not only new ones
- [ ] A fake `X-Forwarded-For` header does not change which IP is blocked
- [ ] A sixth attacker is refused, and customers still reach the shop
- [ ] A trap with no login is freed after 2 minutes
- [ ] An expired block is lifted, and an allowlisted IP is never blocked
- [ ] With the brain stopped, customers still reach the shop and blocked IPs stay blocked
- [ ] `cat /opt/app/dep*` still triggers `canary.opened`
- [ ] A command containing HTML shows as plain text on the dashboard
- [ ] The dashboard API refuses a call without the operator token

## Risks

| Risk | Response |
| --- | --- |
| Existing code is not allowed | Use the small fake SSH server described in BLACKSPIDER.md |
| Round 0 deck named another problem | Ask the organizers today. The earlier PS-CYB-02 plan can be brought back. |
| Docker fails on a laptop | Test all four before the event. Two laptops must run the full demo from checkpoint B onward. |
| No internet at the venue | Build images and download libraries early, if allowed. The demo itself needs no internet. |
| Fewer than two Rust developers | Decide before the start to write the gate and brain in the language two members know best. Blackspider stays in Rust. |
| Starting traps automatically takes too long to build | Start all five traps at startup and only assign them. Replace them with the reset script. |
| Judges say "it's just a honeypot" | Show the second IP being recognized. That is the main difference. |
| Judges think the demo is scripted | Give a judge the attacker terminal and let them type |
