# Phantom: architecture and shared contracts

The gate faces intruders but cannot control Docker. The brain controls Docker but intruders cannot reach it.

```
   OUTSIDE NETWORK (private Docker network, no internet)
 +--------------+  +--------------+  +-----------------+
 | Attacker A   |  | Attacker B   |  | Normal customer |
 +------+-------+  +------+-------+  +--------+--------+
        +-----------------+-------------------+
                          |
                  +-------v--------+   asks for each   +---------------------+
                  | GATE (Rust)    |   connection      | BRAIN (Rust)        |
                  | SSH forwarding +------------------>| intruders, rules,   |
                  | shop proxy     |<------------------+ planted credentials,|
                  | block list     |   forward/refuse  | starts decoys       |
                  +---+--------+---+                   +--+---------------+--+
                      |        |                          |               |
          blocked IPs |        | SSH                      | Docker API    | live events
           stop here  |        |                          |               |
               +------v--+  +--v-----------------------+  |     +---------v----------+
               | Real    |  | TRAP NETWORK, one per    |<-+     | DASHBOARD (React)  |
               | shop    |  | intruder, no internet    |        | 127.0.0.1 only     |
               +---------+  |                          |        +--------------------+
                            |  Blackspider SSH decoy   |
                            |     |  planted password  |
                            |     v                    |
                            |  Intranet decoy          |
                            |     planted shop key     |
                            +--------------------------+
```

Decoys never connect to the brain. The brain reads their output through Docker logs.

## Networks

| Network | Who is on it |
| --- | --- |
| `outside` | Attacker containers, customer script, gate |
| `trap-1` to `trap-5` | Gate, and one intruder's SSH decoy and intranet decoy. The five networks are created at startup and reused. |
| `shop` | Gate, real shop |
| `control` | Gate, brain |
| `ops` | Brain only. Publishes the dashboard on `127.0.0.1`. |

All except `ops` are created with `internal: true`, so they have no internet access.

**Why attackers are containers:** Docker Desktop can hide the real source IP of outside connections, which would break blocking. Attacker containers keep their own IP addresses, work on any laptop, and expose nothing to the venue Wi-Fi.

**Gate hardening:** it listens only on its `outside` address, refuses connections from trap networks, and runs with IP forwarding off.

## Stack

| Part | Choice | Why |
| --- | --- | --- |
| Gate | Rust, Tokio, Axum | Handles raw SSH traffic and HTTP |
| Brain | Rust, Axum, a Docker API client | Can call Blackspider's code directly |
| SSH decoy | Blackspider | Already records commands and system calls |
| Intranet decoy and shop | Python, FastAPI | Fast to write |
| Storage | SQLite | Nothing to host |
| Dashboard | React, TypeScript, Vite | Good live updates |
| Attacker containers | Small Linux image with `ssh`, `sshpass` and `curl` | Scripted and typed attacks |
| Secrets | Environment variables | Never in the repo |

Pick the current stable version of each library when you install it, and commit the lockfiles.

The brain needs the Docker socket, which is close to full control of the laptop. That is why it is not on any network that intruders can reach.

## Planned folders

```
gate/                 M1   forwarding, shop proxy, block list
brain/src/spawner/    M1   starts and destroys decoys
brain/                M2   events, intruders, planted credentials, rules
decoys/intranet/      M3   fake admin website
lab/                  M3   real shop, attacker containers, scripts
blackspider/          M3   Git submodule, starting from 902bb39
dashboard/            M4   React dashboard
docs/                 all  these documents
```

## Shared contracts

Agree on these in the first hour. After that, a change needs all four members to say yes. They let everyone work against sample data before the real parts exist.

### Gate and brain

Both calls need a shared key from an environment variable.

| Endpoint | Purpose |
| --- | --- |
| `POST /internal/decide` | Ask what to do with a new connection or shop request |
| `GET /internal/blocks` | Read every second. The gate keeps a copy, and closes live connections from blocked IPs. |

```json
{ "src_ip": "10.20.0.5", "service": "ssh", "token_sha256": null }
```

```json
{ "action": "forward", "target": "10.31.0.2:22", "intruder_id": "i_01", "rule": "ssh.connect" }
```

`service` is `ssh` or `shop`. `action` is `forward` or `refuse`. For shop requests, the gate sends only the SHA-256 of the API key, so real customers' keys never reach the brain.

### Dashboard and brain

Every call needs the operator token. Keep it in memory, not in localStorage or the URL.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/intruders` | List intruders and their linked IPs |
| `GET /api/intruders/{id}/timeline` | Everything one intruder did |
| `GET /api/events` | Live event stream (SSE). Read it with `fetch`, because `EventSource` cannot send the token. |
| `GET /api/blocks` | Current blocks |
| `DELETE /api/blocks/{ip}` | Unblock |
| `POST /api/intruders/{id}/cut` | Cut |

### Phantom event

Every part of the dashboard is built from this one format.

```json
{
  "seq": 42,
  "ts": "2026-12-04T15:04:05Z",
  "intruder_id": "i_01",
  "src_ip": "10.20.0.5",
  "decoy": "ssh-01",
  "kind": "command",
  "rule": null,
  "detail": { "cmd": "cat /opt/app/deploy-keys.env", "raw": null }
}
```

`kind` is one of `connect`, `login`, `command`, `file_opened`, `decoy_started`, `canary_used`, `ip_linked`, `blocked`, `unblocked` or `cut`.

### Blackspider event (already exists)

```json
{"ts":"2026-11-30T05:21:51.062254Z","session":"1a22ae6fdd5-4d68","src_ip":"10.0.0.9","src_port":5555,"event":"command","cmd":"cd /tmp","cwd":"/home/attacker"}
```

`session_start` means a successful login. Map it to `login`.

### Five details that prevent most bugs

- **Same IP, same decoy.** An intruder who reconnects gets their existing container back.
- **Merging.** When a planted key links two intruder records, keep the older one and move the IPs and events to it.
- **Opened files.** Match a successful `openat` on the planted file's name in the system call log. Commands can hide the name, as in `cat /opt/app/dep*`.
- **Untrusted text.** Commands, log lines and form input come from intruders. Limit line length and show them as plain text, never as HTML.
- **Ready decoys.** Keep one SSH decoy started in advance, with its planted file already inside. The steps are in [COMPONENTS.md](COMPONENTS.md).
