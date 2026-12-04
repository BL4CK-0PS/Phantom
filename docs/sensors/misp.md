# MISP: threat-intelligence enrichment

**Owner:** Dharshan · **Priority:** P2 · **Architecture:** [§4](../PHANTOM_Complete_Architecture.md#4-high-level-architecture), [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine)

MISP tells PHANTOM whether an indicator (IP address, domain, hash) is already known from threat-intelligence feeds. It is **context, never evidence**: a MISP hit is shown beside the event it enriches and does not count toward risk unless a documented risk rule says so.

## Deploy

1. Run MISP with the official `MISP/misp-docker` project. It is a large stack; a separate machine is fine.
2. Bind the web UI to the analyst-zone address only ([UFW](ufw.md)).
3. Log in, change the default admin password, and create:
   - an organisation for the lab
   - a user for PHANTOM with the ordinary **User** role (read access is enough)
4. Generate an auth key for that user. Store it as the `PHANTOM_MISP_API_KEY` secret (environment or Docker secret). Never commit it.
5. Enable feeds: *Sync Actions → Feeds*, enable the default free feeds you want (for example CIRCL OSINT), then fetch and store them.
6. **Do not share outward.** Configure no sync servers, do not publish lab events, and do not send sightings from PHANTOM unless the team decides to (architecture §11.3).

## Check a lookup by hand

```bash
curl -sS -X POST "https://<misp address>/attributes/restSearch" \
  -H "Authorization: ${PHANTOM_MISP_API_KEY}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"returnFormat": "json", "value": "198.51.100.7", "limit": 20}'
```

If MISP uses a self-signed certificate in the lab, trust that certificate explicitly rather than turning TLS verification off.

## Enrichment client (in `phantom-worker`)

- **What to look up:** `network.dst_ip`, `network.src_ip`, DNS query names and destination hosts from `network_attempt`, `protocol_record` and `firewall_block` events, plus any file hashes.
- **Where:** only the team's own MISP instance. Never send lab indicators to third-party services.
- **Store** one `enrichments` row per lookup: `indicator`, `indicator_type`, `matched`, `misp_event_ids`, `tags`, `looked_up_at`, `expires_at`. Never modify the event.
- **Cache:** reuse an unexpired result for the same indicator instead of asking again.
- **Failures:** if MISP is down, record no enrichment and carry on. Enrichment must never block ingestion.

## In the UI

Show enrichment in the evidence panel with the MISP event IDs, tags and lookup time, visibly labeled as context ([UI design system](../frontend/ui-design-system.md)).

## Tests

- A MISP match never appears as an observed event.
- A MISP outage does not stop ingestion.
- Fixtures: one matched and one unmatched `restSearch` response.
