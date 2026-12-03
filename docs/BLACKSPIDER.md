# Blackspider: Phantom's SSH decoy

**Blackspider is the fake Linux server inside Phantom.** It gives an intruder a working shell and records every command and system call. Phantom adds everything around it: fresh decoys per intruder, planted credentials, movement tracking and blocking.

Source: https://github.com/Mr-IR0k-oo1/Blackspider (MIT). This page is based on reading the source at commit `902bb39`. Nothing here has been built or run yet, so test it early.

## What Phantom uses

| Part | Use in Phantom | Ready today? |
| --- | --- | --- |
| `fake-shell` and the honeypot image | The SSH decoy | Yes, after the changes below |
| `events.jsonl` | Live feed of logins and commands | Yes |
| `syscalls.log` | Shows that a planted file was opened, however the command was typed | Yes |
| `clean_event` in `cleaner.rs` | Phantom's Rust code calls it to decode base64 and hex commands | Yes, with `default-features = false` |
| `IntentService` in `intent.rs` | MITRE ATT&CK tactic for each command | Only with model files that are not in the repo |

`assets/` is empty in the repo, so tactic labels are "build if ahead". Quote no accuracy figure unless you measured it.

## How events reach Phantom

```
 SSH decoy container --> log volume --> log reader container --> docker logs --> brain
                                        (read-only, no network)
```

The log reader only runs `tail -q -F` on the two log files. It sits outside the decoy, so the intruder cannot see it in the process list. Lines starting with `{` are events. The rest are system calls.

Each intruder has their own container, so the container tells Phantom who it is. The source IP in Blackspider's events is the gate's address, not the intruder's. Use the gate's record for the real IP.

## Changes needed

Make these during the Raid, on a branch, so event work is separate from earlier work. The first four remove obvious signs that this is a honeypot.

- [ ] Rename the user `attacker` to `deploy`. The prompt currently reads `attacker@web-prod-01`.
- [ ] Install `fake-shell` as `/usr/local/bin/bash`. `cat /etc/passwd` currently shows `fake-shell` as the login shell.
- [ ] Change the default log folder in `config.rs` and the Dockerfile. `ls /` currently shows `/honeypot`. Do not use an environment variable, because `env` would show it.
- [ ] Share one set of SSH host keys across all decoys, so a new container does not trigger a host key warning
- [ ] Replace the fixed `password123` with `DECOY_SSH_PASSWORD`, set when the image is built
- [ ] Set `AllowTcpForwarding no` in the SSH server settings. Forwarded connections do not pass through `fake-shell`, so they would not be logged.
- [ ] Keep a bare `bash` or `sh` inside the fake shell. Today a nested shell hides its commands, and its trace arrives only when it ends. Add a test.

## Safety rules

Blackspider runs intruder commands for real. These are not optional.

1. **Never run `fake-shell` outside a container.**
2. **Do not use the repo's `docker-compose.yml` as it is.** It publishes port 2222 on every network interface with the password `password123`, and it allows outbound traffic. Anyone on the venue Wi-Fi could log in and use the laptop to attack others.
3. **Publish no decoy port.** Intruders connect from attacker containers on a private Docker network.
4. **No way out.** Every trap network is created with `internal: true`.
5. **No real data.** No host folders, no real keys, no Docker socket.
6. **Attack only our own lab containers.** Never point the attack scripts at anything else.

### Container settings

| Setting | Value |
| --- | --- |
| Network | One of `trap-1` to `trap-5`, internal only, never shared by two intruders at once |
| Capabilities | Drop all, then add back only what the SSH server needs. Find the list by testing. |
| Privileges | `no-new-privileges` |
| Limits | 512 MB memory, 100 processes, 1 CPU |
| Logs | One named volume per decoy, read-only for the log reader |
| Lifetime | 15 minutes, then destroyed with its volume |

## Known limits

- An intruder can find `strace` in the process list, or notice there is no internet.
- `/.dockerenv` shows it is a container.
- Commands typed inside another program, such as Python, are not logged one by one.
- An intruder can append to or truncate the raw logs. Phantom copies lines as they arrive, so earlier lines are kept. A forged line affects only that intruder's own record.
- A container shares the host's kernel, so it is weaker isolation than a separate virtual machine.

Planted credentials still work when the logs miss something, because their use is seen by the next decoy or the gate.

## Existing code

Blackspider was written before the event (last push 30 Nov 2026). Add it as a Git submodule at `blackspider/`, starting from `902bb39`, so it is clear what existed before. Ask the organizers if this is allowed, and tell the judges.

**If it is not allowed:** M3 writes a small fake SSH server during the event that answers about 15 commands with prepared text. Planted credentials, movement tracking and blocking all still work. System call detection is lost.
