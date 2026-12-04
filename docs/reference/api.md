# API reference (draft)

REST and WebSocket interface of `phantom-api`. Expands [architecture §9](../PHANTOM_Complete_Architecture.md#9-api-design).

**Owner:** Kishanth. **Consumer:** Amirtha. **Status:** planned. The contract lives in `crates/phantom-api-contracts`; this page must match it.

## Conventions

- Base path: `/api/v1`.
- JSON bodies; timestamps in RFC 3339 UTC.
- Lists return `{ "items": [...], "next_cursor": "..." }`. Pass `cursor` to get the next page and `limit` (default 50, max 200) to change the page size.
- Errors return `{ "error": { "code": "not_found", "message": "..." } }` with a matching HTTP status.

## Authentication and roles

- Browser sessions use an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, validated on the server for every request. The frontend never stores tokens in `localStorage`.
- Use a maintained session/auth library for Axum rather than hand-rolled session code. Check its maintenance status before adding it.
- State-changing requests require CSRF protection.

| Role | Can |
|---|---|
| `analyst` | Read everything below except audit details marked admin |
| `admin` | Everything `analyst` can, plus create and change policies and firewall profiles |

Sensors do not call the API. Adapters run inside `phantom-worker` and read sensor output from read-only mounts, so the ingestion path has no network endpoint to authenticate.

## Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/auth/login` | — | Start a session |
| POST | `/auth/logout` | any | End the session |
| GET | `/me` | any | Current user and role |
| GET | `/dashboard/overview` | analyst | Counts, sensor health summary, active investigations |
| GET | `/sensors` | analyst | Sensors with status and last-seen time |
| GET | `/sensors/{id}/health` | analyst | Health history |
| GET | `/events` | analyst | Search events. Filters: `sensor`, `event_type`, `evidence_type`, `session_id`, `asset_id`, `community_id`, `from`, `to` |
| GET | `/events/{id}` | analyst | Event with provenance and raw-event reference |
| GET | `/events/{id}/enrichments` | analyst | MISP enrichment for the event |
| GET | `/events/{id}/pcap` | analyst | Arkime link data (`community_id`, time range) if captured |
| GET | `/assets` | analyst | Synthetic assets |
| GET | `/assets/{id}/relationships` | analyst | Asset relationships |
| GET | `/sessions` | analyst | Sensor sessions |
| GET | `/investigations` | analyst | Investigations. Filter: `status` |
| GET | `/investigations/{id}` | analyst | Investigation summary |
| GET | `/investigations/{id}/evidence` | analyst | Events in the investigation, timeline order |
| GET | `/investigations/{id}/graph` | analyst | `{ nodes, edges }`; every edge carries `method`, `confidence` and `supporting_event_ids` |
| GET | `/investigations/{id}/risk` | analyst | Latest risk assessment with contributing rules and evidence |
| GET | `/policies` | analyst | Policies |
| POST | `/policies` | admin | Create a policy version |
| GET | `/actions` | analyst | Policy executions and their verification results |
| GET | `/environment` | analyst | Environment state |
| GET | `/environment/decoys` | analyst | Decoy inventory |
| GET | `/environment/firewall` | analyst | Active firewall profile and last verification per lab host |
| GET | `/reports` | analyst | Reports |
| GET | `/audit` | admin | Audit records |
| GET | `/notifications` | analyst | Notifications after `after_seq`, for WebSocket resume |

No endpoint accepts a shell command, a free-form target address or raw firewall rules.

## WebSocket

Connect to `/api/v1/ws` with the session cookie. Messages are notifications only; fetch the record through REST.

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

**Resume after reconnect:** keep the highest `seq` received. After reconnecting, call `GET /notifications?after_seq=<seq>` and process what you missed before handling live messages.
