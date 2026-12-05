# Arkime: full packet capture

**Owner:** Dharshan · **Priority:** P3 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine)

Arkime records full packets from the lab bridge and indexes sessions in a search backend. Alerts can be wrong; Arkime lets an analyst check the actual traffic. PHANTOM stores only links (`pcap_refs`), never packets.

Arkime is the heaviest component: it needs its own OpenSearch or Elasticsearch node and disk space for PCAP. Bring it up last, and only if the machine has room after the P0–P2 services ([deployment](../operations/deployment.md)).

## Deploy

1. Run a single-node OpenSearch or Elasticsearch for Arkime. Do not publish its port; keep it on the host or an internal Docker network.
2. Install Arkime from the official packages on the lab VM (or a dedicated capture machine attached to the lab bridge).
3. Run the configuration script and answer its prompts: capture interface `br-honeynet` and the search backend URL.
   ```bash
   sudo /opt/arkime/bin/Configure
   ```
4. Initialize the database:
   ```bash
   sudo /opt/arkime/db/db.pl http://<search backend>:9200 init
   ```
5. Add an admin user without leaving the password in shell history:
   ```bash
   read -rs ARKIME_ADMIN_PASSWORD
   sudo /opt/arkime/bin/arkime_add_user.sh admin "Admin" "$ARKIME_ADMIN_PASSWORD" --admin
   unset ARKIME_ADMIN_PASSWORD
   ```
6. In `/opt/arkime/etc/config.ini`, check `interface=br-honeynet`, `pcapDir`, and set `freeSpaceG` so old PCAP is deleted before the disk fills. *Verify* setting names against your Arkime version.
7. Start capture and the viewer:
   ```bash
   sudo systemctl enable --now arkimecapture arkimeviewer
   ```
8. Restrict the viewer (`8005/tcp`) to the analyst zone ([UFW](ufw.md)).
9. Check it works: connect to the decoy from the simulator, open the viewer, and find the session. Confirm its Community ID matches Suricata's and Zeek's records for the same connection.

## PHANTOM integration

- When the worker stores a network event that has a `community_id`, it writes a `pcap_refs` row: `community_id`, `start_time`, `end_time` (event time ± a small window), `arkime_node`.
- `GET /api/v1/events/{id}/pcap` returns that row; the frontend builds the link:
  ```text
  https://<arkime>:8005/sessions?expression=communityId%20%3D%3D%20%22<community_id>%22&startTime=<epoch>&stopTime=<epoch>
  ```
  *Verify* the `communityId` field name and the time parameters in your Arkime version.
- The link may find nothing if capture was down or the PCAP has already been deleted. The UI says "packets may not be available" rather than promising them.

## Health

- Capture and viewer services running.
- Packet drops reported by Arkime capture.
- Free disk space against `freeSpaceG`.

## Implementation in this repository

- Builder: `crates/phantom-arkime` (link format, Community ID validation, ±window). Worker step: `apps/phantom-worker/src/intel.rs`, enabled only when `PHANTOM_ARKIME_BASE_URL` is set, so no reference is written where no Arkime is deployed.
- `pcap_refs` holds one row per flow (overlapping windows are widened). `GET /api/v1/events/{id}/pcap` returns it; the frontend builds the link from it.
- Config template and renderer: `sensors/arkime/deploy/` (`render_config.py` validates every value and writes mode 600). Adds `bpf=net <ARKIME_CAPTURE_NET>` so only the honeynet is captured, `maxFileSizeG`, `rotateIndex`, `dropUser`/`dropGroup`, and `authMode=digest` (no anonymous viewer).
- **Retention.** PCAP: `freeSpaceG` deletes the oldest files first. Sessions: expire old indices daily, for example `/opt/arkime/db/db.pl http://127.0.0.1:9200 expire daily 7` from cron. Set `PHANTOM_ARKIME_RETENTION_HOURS` to match.
- **Missing or expired sessions.** `phantom_arkime::availability` classifies a reference as `pending` (window still open), `retained`, `possibly_expired` (older than the stated retention) or `unknown` (no retention stated: "packets may not be available"). It is not yet returned by `GET /events/{id}/pcap`, whose response shape is Kishanth's and Amirtha's contract (see the completion report, decision D10).
- Health: `sensors/arkime/deploy/health.sh` (services active, free space against the floor, newest PCAP age; read-only).
- Not verified against a real Arkime: the `communityId` expression and `startTime`/`stopTime` parameters follow the documented format only.
