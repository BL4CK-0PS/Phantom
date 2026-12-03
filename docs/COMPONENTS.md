# Phantom: component reference

Look up the details of each part here. For the reasons behind them, see [SPEC.md](SPEC.md) and [ARCHITECTURE.md](ARCHITECTURE.md).

## Words we use

| Word | Meaning |
| --- | --- |
| Trap | One set of decoys: an SSH decoy, its log reader and an intranet decoy, on one trap network |
| Slot | One of five fixed trap networks, `trap-1` to `trap-5` |
| Bait | A planted password or key (a canary token) |
| Visitor | Someone who connected but has not logged in |
| Intruder | Someone who logged in to a decoy or used bait |

## Trap lifecycle

```
 ready --(someone connects)--> assigned --(cut or 15 minutes)--> destroyed --> slot is free
                                  |
                                  +--(no login after 2 minutes)--> destroyed
```

**Making a trap**

1. Pick a free slot.
2. Create the bait values and store them with the trap's ID.
3. Create the log volume and the SSH decoy, and copy in the planted file.
4. Start the SSH decoy and its log reader.
5. Create the intranet decoy, but do not start it. Starting a created container is faster.
6. Mark the trap `ready`.

Bait belongs to the trap from the start, so a ready trap can be given to anyone. Assigning the trap to an intruder assigns its bait too.

**When someone connects to SSH**

1. The gate calls `POST /internal/decide`.
2. A cut IP is refused. An IP that already has a trap goes back to it.
3. Otherwise the brain assigns a ready trap. If none is ready, it starts one in a free slot. If no slot is free, it refuses.
4. The gate copies bytes in both directions.
5. The brain prepares the next ready trap in the background.

**Cut**

1. Mark the intruder `cut`. Block every linked IP from both the shop and SSH for the block time.
2. The gate closes their live connections at its next block check.
3. Destroy the trap's containers and log volume. Events stay in the database.

## Brain data (SQLite)

| Table | Columns |
| --- | --- |
| `traps` | `id`, `slot`, `state`, `intruder_id`, `created_at`, `assigned_at`, `destroyed_at` |
| `intruders` | `id`, `status`, `first_seen`, `merged_into` |
| `intruder_ips` | `ip`, `intruder_id`, `rule`, `first_seen` |
| `bait` | `id`, `trap_id`, `kind`, `value`, `value_sha256`, `opened_at`, `used_at` |
| `events` | `seq`, `ts`, `intruder_id`, `src_ip`, `decoy`, `kind`, `rule`, `detail_json` |
| `blocks` | `ip`, `intruder_id`, `rule`, `scope`, `created_at`, `expires_at`, `lifted_at` |

- `status` is `visitor`, `intruder` or `cut`.
- `scope` is `shop` (block) or `all` (cut).
- `kind` in `bait` is `intranet_login` or `shop_key`.
- Bait is stored as plain text because it opens nothing real. Real keys are never stored.
- `value_sha256` is indexed, because the gate sends only hashes.
- Use parameterized queries only. Almost every value comes from an intruder.

## Bait

The planted file is `/opt/app/deploy-keys.env`, readable by the user `deploy`:

```
# intranet deploy account, rotate after release
INTRANET_URL=http://intranet
INTRANET_USER=ops-<4 random characters>
INTRANET_PASS=<24 random characters>
```

The shop key is `shop_` followed by 32 random characters. Use a cryptographic random generator for both. Do not copy the key format of a real company.

## Gate

| Listener | Where | Goes to |
| --- | --- | --- |
| SSH, port 22 | `outside` only, alias `web-prod-01` | The assigned SSH decoy |
| HTTP, port 80 | `outside` only, alias `shop` | The real shop |

- The client IP is the address of the connection. Ignore `X-Forwarded-For`, because anyone can write it.
- A blocked shop request gets a plain `403` with no reason. A refused SSH connection is closed.
- Set time limits on connecting, on idle connections and on calls to the brain.

## Real shop

| Page | Needs a key | Returns |
| --- | --- | --- |
| `GET /` | No | Product page |
| `GET /api/products` | No | Product list |
| `GET /api/orders` | Yes, `Authorization: Bearer` | Made-up orders |

## Intranet decoy

Its name on the trap network is `intranet`. It accepts only its own trap's username and password, given to it when the container is created.

| Page | Shows |
| --- | --- |
| `GET /` | Login form |
| `POST /login` | Sets a session cookie, or shows an error |
| `GET /home` | Made-up company news and links |
| `GET /backups` | A backup job with the planted shop key |

It writes one JSON line per event to its output:

```json
{"event":"login","user":"ops-7f3a","ok":true}
{"event":"page","path":"/backups"}
```

Keep the HTML short. During the demo it is read with `curl` in a terminal.

## Dashboard

```
 +--------------------------------------------------------------+
 | PHANTOM      2 intruders    3 blocked IPs    1 decoy ready   |
 +------------------------------+-------------------------------+
 | MOVEMENT MAP                 | LIVE TIMELINE                 |
 | outside -> SSH -> intranet   | 15:04:05 login   ssh-01       |
 |              \-> shop BLOCKED| 15:04:05 blocked 10.20.0.5    |
 |                              | 15:04:31 file_opened          |
 +------------------------------+-------------------------------+
 | INTRUDER i_01   IPs: 10.20.0.5, 10.20.0.6            [ Cut ] |
 | Rules fired: ssh.login, canary.opened, canary.linked         |
 +--------------------------------------------------------------+
 | BLOCKS  10.20.0.5  ssh.login  expires 16:04      [ Unblock ] |
 +--------------------------------------------------------------+
```

- Ask for confirmation before Cut. It cannot be undone.
- Use words as well as colors for status, so it reads well on a projector.
- Show "Disconnected" when the live stream drops, then reconnect and reload the timeline.

## Settings

Real values go in `.env`, which is never committed. Commit `.env.example` with empty values.

| Variable | Used by | Meaning |
| --- | --- | --- |
| `PHANTOM_INTERNAL_KEY` | Gate, brain | Shared key for `/internal` calls |
| `PHANTOM_OPERATOR_TOKEN` | Brain | Dashboard access |
| `PHANTOM_ALLOWLIST` | Brain | IPs that are never blocked |
| `PHANTOM_BLOCK_MINUTES` | Brain | Default 60 |
| `PHANTOM_TRAP_MINUTES` | Brain | Default 15 |
| `PHANTOM_VISITOR_MINUTES` | Brain | Default 2 |
| `DECOY_SSH_PASSWORD` | SSH decoy build, lab | Weak on purpose. Used nowhere else. |
| `SHOP_API_KEY` | Shop, customer script | The lab's only valid shop key |

The gate and brain refuse to start if a required key is missing.
