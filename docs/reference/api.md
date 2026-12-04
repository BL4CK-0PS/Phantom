# API reference

REST and WebSocket interface of `phantom-api`. Expands [architecture §9](../PHANTOM_Complete_Architecture.md#9-api-design).

**Owner:** Kishanth. **Consumer:** Amirtha. **Status:** implemented in `apps/phantom-api`. Types live in `crates/phantom-api-contracts`, and example responses for every endpoint are in `crates/phantom-api-contracts/mocks/*.json`. A test keeps the mocks in sync with the types; regenerate them with `PHANTOM_UPDATE_MOCKS=1 cargo test -p phantom-api-contracts mocks`.

## Conventions

- Base path: `/api/v1`.
- JSON bodies; timestamps in RFC 3339 UTC.
- Lists return `{ "items": [...], "next_cursor": "..." }`. Pass `cursor` to get the next page and `limit` (default 50, max 200) to change the page size.
- Errors return `{ "error": { "code": "not_found", "message": "..." } }` with a matching HTTP status. Codes: `bad_request` (400, or 422 for well-formed JSON of the wrong shape), `unauthorized` (401), `forbidden` and `csrf_header_missing` (403), `not_found` (404), `conflict` (409), `rate_limited` (429), `not_implemented` (501), `internal` (500, details only in the server log).
- Unknown query parameters are rejected with 400, as are unknown enum values and malformed cursors.
- Request bodies over 64 KiB are rejected with 413.
- `GET /healthz` (outside `/api/v1`, no session) returns 200 when the database answers.

## Authentication and roles

- Sessions use `axum-login` 0.19 with `tower-sessions` 0.15, stored in PostgreSQL. The cookie `phantom_session` is `HttpOnly`, `Secure`, `SameSite=Strict`, and expires after 8 hours of inactivity. Every protected request checks the session on the server. The frontend never stores tokens in `localStorage`; send requests with `credentials: "include"`.
- Login rotates the session ID. Logout deletes the session on the server. Changing a user's password ends their sessions.
- **CSRF:** every `POST` (login included) must send the header `x-phantom-csrf: 1`. A cross-site page cannot add a custom header without a CORS preflight, which the API never approves. Together with `SameSite=Strict`, this blocks CSRF.
- Passwords are Argon2id hashes. A wrong password and an unknown username get the same 401 in about the same time.
- After 5 failed sign-ins for one username within 15 minutes, `/auth/login` returns 429 for that username until the window passes.
- Users are created on the server: `printf '%s\n' "$PASSWORD" | phantom-api create-user <username> <analyst|admin>`. The password must be at least 12 characters. There is no sign-up endpoint.

| Role | Can |
|---|---|
| `analyst` | Every `GET` below except `/audit` |
| `admin` | Everything `analyst` can, plus `POST /policies` and `GET /audit` |

PHANTOM is single-tenant: every analyst sees every investigation in the lab. Authorization is by role, checked in each handler. Firewall profiles are loaded by deployment, not through the API.

Sensors do not call the API. Adapters run inside `phantom-worker` and read sensor output from read-only mounts, so the ingestion path has no network endpoint to authenticate.

## Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/auth/login` | — | Start a session. Body `{ "username", "password" }`; returns `Me` |
| POST | `/auth/logout` | any | End the session; returns 204 |
| GET | `/me` | any | Current user and role |
| GET | `/dashboard/overview` | analyst | Counts, sensor health summary, active investigations |
| GET | `/sensors` | analyst | Sensors with status and last-seen time |
| GET | `/sensors/{id}/health` | analyst | Health history |
| GET | `/events` | analyst | Search events, newest first. Filters: `sensor`, `event_type`, `evidence_type`, `session_id`, `asset_id`, `community_id`, `from`, `to` (RFC 3339) |
| GET | `/events/{id}` | analyst | Event with provenance and raw-event reference |
| GET | `/events/{id}/enrichments` | analyst | MISP enrichment for the event |
| GET | `/events/{id}/pcap` | analyst | Arkime link data (`community_id`, time range); 404 if not captured |
| GET | `/assets` | analyst | Synthetic assets |
| GET | `/assets/{id}/relationships` | analyst | Asset relationships |
| GET | `/sessions` | analyst | Sensor sessions |
| GET | `/investigations` | analyst | Investigations, newest first. Filter: `status` (`open`, `closed`) |
| GET | `/investigations/{id}` | analyst | Investigation summary |
| GET | `/investigations/{id}/evidence` | analyst | Events in the investigation, timeline order (up to 1000) |
| GET | `/investigations/{id}/graph` | analyst | `{ nodes, edges }`. Every edge carries `method` (`structural` for membership edges), `supporting_event_ids`, and `confidence` and `limitations` for evidence links. Predictions attach with `PREDICTS`, never as observed evidence |
| GET | `/investigations/{id}/risk` | analyst | Latest risk assessment with contributing rules and evidence; 404 before the first assessment |
| GET | `/policies` | analyst | Latest version of each policy |
| POST | `/policies` | admin | Create a policy (omit `id`) or a new version of one (give `id`); returns 201. Refused: an always-true condition, an unapproved firewall profile (400), an unknown action type (422) |
| GET | `/actions` | analyst | Policy executions, newest first, with safety and verification results. `success` only after verification; an unverifiable action is `uncertain` |
| GET | `/environment` | analyst | Environment state |
| GET | `/environment/decoys` | analyst | Decoy inventory |
| GET | `/environment/firewall` | analyst | Active firewall profile and last verification per lab host |
| GET | `/reports` | analyst | Grounded investigation report (`?investigation_id=` optional; defaults to newest investigation) |
| GET | `/audit` | admin | Audit records |
| GET | `/notifications` | analyst | Notifications after `after_seq` (oldest first), for WebSocket resume. `next_cursor` is the last `seq` |

No endpoint accepts a shell command, a free-form target address or raw firewall rules.

## WebSocket

Connect to `/api/v1/ws` with the session cookie. Messages are notifications only; fetch the record through REST. Messages from the client are ignored.

The `Origin` header must match the API's own host, or the origin set in `PHANTOM_ALLOWED_ORIGIN` (for a dev server on another port). Otherwise the upgrade is refused with 403.

```json
{ "seq": 1842, "type": "investigation.updated", "ref": { "investigation_id": "inv_01J…" }, "at": "2026-12-04T06:00:03Z" }
```

| `type` | `ref` contains |
|---|---|
| `event.ingested` | `event_id` |
| `investigation.created` / `investigation.updated` | `investigation_id` |
| `evidence.linked` | `investigation_id`, `link_id` |
| `risk.updated` | `investigation_id` |
| `sensor.health_changed` | `sensor_id` |
| `policy.triggered` | `execution_id` |
| `action.completed` / `action.failed` | `execution_id` |

**Resume after reconnect:** keep the highest `seq` received and reconnect with `/api/v1/ws?after_seq=<seq>`. The server replays what you missed (up to 1000 messages) before live ones, with no gap or duplicate. `GET /notifications?after_seq=<seq>` serves the same data over REST. If a client falls too far behind, the server closes the socket with code 1013; reconnect with `after_seq`.
