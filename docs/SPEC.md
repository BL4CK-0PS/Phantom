# Phantom: product spec

Clash of Commits, PS-CYB-03: "Build a Living Hacker Trap (Smart Decoy System)"

Related files: [ARCHITECTURE.md](ARCHITECTURE.md) · [COMPONENTS.md](COMPONENTS.md) · [BLACKSPIDER.md](BLACKSPIDER.md) · [SECURITY.md](SECURITY.md) · [BUILD_PLAN.md](BUILD_PLAN.md) · [PITCH.md](PITCH.md)

## What Phantom is

**Phantom gives every intruder their own fake network, follows them through it, and blocks them from the real one.**

Most honeypots are a single fake server that records what happens. They do not change, and they do not protect anything. Phantom does both.

Three things set it apart:

- **Each intruder gets unique bait.** Phantom plants fake passwords and keys made for that one intruder. If a key turns up later from a different IP address, Phantom knows who it came from.
- **The trap grows.** When an intruder opens a planted file, Phantom starts the fake system that file points to.
- **It protects the real service.** An intruder is blocked from the real shop as soon as they log in to a decoy.

**Blackspider is the SSH decoy.** It is our existing Rust honeypot, and it records every command and system call. See [BLACKSPIDER.md](BLACKSPIDER.md).

## How this matches the problem

Only the one-line summary and tags were readable on the official site: "An active deception honeynet that spins up believable decoys, tracks intruder movements, and auto-blocks threats."

| Official wording | In Phantom |
| --- | --- |
| Spins up believable decoys | A new SSH decoy per intruder, and an intranet decoy started on demand |
| Tracks intruder movements | Timeline and movement map, linked by planted credentials |
| Auto-blocks threats | The gate blocks every IP linked to an intruder |
| Tag: Isolated Containers | One internal Docker network per intruder |
| Tags: Deception, Honeypots | Blackspider and the intranet decoy |
| Tag: Canary Tokens | Unique planted passwords and keys |

## Assumptions to confirm

- The Round 0 deck allows PS-CYB-03. If it named another problem, ask the organizers before changing.
- The organizers allow existing code. Blackspider was written before the event.
- Two of the four members can write Rust.

## Scope

Build the first list before anything else. Nothing in the second list starts before checkpoint B passes (see [BUILD_PLAN.md](BUILD_PLAN.md)).

**Must build**

1. Gate that all traffic to the shop and the SSH decoy passes through
2. Blackspider SSH decoy, one fresh container per intruder
3. Intranet decoy: a fake internal admin website
4. Planted credentials, unique to each intruder
5. Timeline and movement map for each intruder
6. Automatic blocking, with expiry and manual unblock
7. Linking a new IP address to a known intruder
8. Starting the intranet decoy on demand
9. Detecting an opened file from system calls
10. Cut button that destroys an intruder's decoys
11. A small real shop to protect, and a normal customer script

**Build if ahead**

1. MITRE ATT&CK tactic for each command, if the team has Blackspider's model files
2. One-page incident report for each intruder
3. Third decoy: a fake database
4. Hash-chained evidence log

**Will not build**

- Anything that attacks the intruder back
- Decoys exposed to the venue network or the internet
- User accounts and a login system. The dashboard runs on the local machine only, with one operator token.
- A numeric threat score. A named rule with a reason is easier to defend.
- Cloud deployment or Kubernetes

## Rules

| Rule | What happened | What Phantom does |
| --- | --- | --- |
| `ssh.connect` | Someone connects to the SSH decoy | Start a decoy for them. No block, because it could be a mistake. |
| `ssh.login` | They log in to the decoy | Mark as intruder. Block their IP from the shop. |
| `canary.opened` | They open a planted file | Start the intranet decoy that the file points to |
| `canary.used` | They use a planted password on the intranet decoy | Record the movement. Show the next planted key. |
| `canary.linked` | A planted key is used at the shop, from any IP | Link that IP to the intruder the key was made for. Block it. |
| `limit.reached` | 15 minutes pass, or a resource limit is hit | Cut |
| `operator.cut` | A person presses Cut | Cut |

**Block** means no access to the shop. The decoys stay open, so the team keeps learning. **Cut** means every linked IP loses access to everything until the block expires, and the decoys are destroyed.

Blocks expire after 1 hour. An allowlist protects the team's own addresses. A person can undo any block.

### Planted credentials

| Bait | Where it is planted | What it opens |
| --- | --- | --- |
| Intranet username and password | `/opt/app/deploy-keys.env` in the SSH decoy | The intranet decoy |
| Shop API key | "Backups" page in the intranet decoy | Nothing. Using it at the shop triggers `canary.linked`. |

Each value is random and made for one intruder. It never works on the real shop.

### If part of Phantom fails

| Failure | Result |
| --- | --- |
| Brain is down | The gate keeps the last known blocks, keeps the shop open to everyone else, and refuses new decoy connections |
| Docker cannot start a decoy | The SSH connection is refused |
| All five traps are in use | New SSH connections are refused. The shop is not affected. A trap with no login is freed after 2 minutes. |

## What Phantom does not protect against

Say these before a judge does.

- **Intruders who never touch a decoy.** Phantom adds to normal security. It does not replace it.
- **Shared IP addresses.** Blocking one can affect other people behind it. That is why blocks expire and can be undone.
- **Experts who look for signs.** Some signs of a honeypot remain, listed in BLACKSPIDER.md.
- **Container escape.** A container is weaker isolation than a separate virtual machine. Production use needs virtual machines.
- **Copied keys.** If an intruder shares a planted key, Phantom links the second person to the first.
