# Data model (PostgreSQL, draft)

Reference for PHANTOM's tables and key columns. Expands [architecture §7](../PHANTOM_Complete_Architecture.md#7-data-storage-design).

**Owner:** Kishanth. **Status:** planned. Column lists are the minimum; migrations are the final word once they exist.

Conventions: primary keys are prefixed ULID strings (`evt_…`, `inv_…`); timestamps are `timestamptz` in UTC; IP addresses use `inet`; sensor-specific detail goes in `jsonb`.

## Environment

| Table | Key columns |
|---|---|
| `organizations` | `id`, `name`, `created_at` |
| `assets` | `id`, `org_id` → organizations, `kind` (`host`, `service`, `decoy`), `name`, `address inet`, `profile`, `state`, `created_at` |
| `identities` | `id`, `org_id`, `username`, `display_name`, `is_decoy_credential bool`. Never store a real credential. |
| `asset_relationships` | `id`, `from_asset_id`, `to_asset_id`, `kind`, `created_at` |
| `firewall_profiles` | (`id`, `version`) PK, `name`, `target_kind` (`vm`, `container`), `rules jsonb`, `created_by`, `created_at` |
| `firewall_state` | `asset_id` PK, `profile_id`, `profile_version`, `applied_by_execution_id`, `verified_at`, `verification jsonb` |

## Sensors and evidence

| Table | Key columns |
|---|---|
| `sensors` | `id`, `kind` (`blackspider`, `suricata`, …), `instance_name`, `host_asset_id`, `adapter_version`, `registered_at` |
| `sensor_health` | `sensor_id`, `observed_at`, `status`, `last_event_at`, `capture_drops`, `details jsonb` |
| `ingest_cursors` | (`sensor_id`, `source_file`) PK, `file_identity` (inode or rotation name), `byte_offset`, `updated_at` |
| `raw_events` | `id`, `sensor_id`, `received_at`, `source_file`, `source_offset`, `payload jsonb`, `payload_sha256`, `validation_status` (`accepted`, `quarantined`), `quarantine_reason` |
| `events` | `id`, `schema_version`, `raw_event_id` → raw_events, `sensor_id`, `event_type`, `evidence_type`, `ts`, `source_time_raw`, `ingested_at`, `asset_id`, `session_id`, `command_id`, `community_id`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `rule_id`, `rule_name`, `data jsonb`, `quality jsonb`, `dedup_key` **unique** |
| `sessions` | `id`, `sensor_id`, `external_session_id`, `src_ip`, `started_at`, `ended_at`, `asset_id` |
| `enrichments` | `id`, `event_id` → events, `indicator`, `indicator_type`, `provider` (`misp`), `matched bool`, `misp_event_ids text[]`, `tags text[]`, `looked_up_at`, `expires_at` |
| `pcap_refs` | `id`, `community_id`, `start_time`, `end_time`, `arkime_node`, `created_at` |

Field meanings for `events` are in the [event schema](event-schema.md).

## Investigations

| Table | Key columns |
|---|---|
| `investigations` | `id`, `title`, `status` (`open`, `closed`), `created_at`, `updated_at` |
| `investigation_events` | (`investigation_id`, `event_id`) PK, `added_at`, `reason` |
| `evidence_links` | `id`, `investigation_id`, `from_kind`, `from_id`, `to_kind`, `to_id`, `relation` (architecture §5.5 edge names), `method`, `confidence numeric`, `supporting_event_ids text[]`, `interval tstzrange`, `limitations`, `created_at` |
| `risk_assessments` | `id`, `investigation_id`, `score numeric`, `confidence numeric`, `rules_version`, `contributing jsonb` (rule → evidence IDs), `assessed_at` |

Risk and confidence are separate columns and must never be combined into one.

## Control and audit

| Table | Key columns |
|---|---|
| `policies` | (`id`, `version`) PK, `name`, `condition jsonb`, `action_type`, `action_params jsonb`, `cooldown_secs`, `max_executions`, `enabled`, `created_by`, `created_at` |
| `policy_executions` | `id`, `policy_id`, `policy_version`, `idempotency_key` **unique**, `trigger_event_ids text[]`, `status` (`pending`, `rejected`, `executing`, `success`, `failed`, `uncertain`), `safety_result jsonb`, `verification_result jsonb`, `started_at`, `finished_at` |
| `audit_records` | `id`, `at`, `actor`, `action`, `target`, `details jsonb` |

`audit_records` is append-only: the application's database role has `INSERT` and `SELECT` on it, not `UPDATE` or `DELETE`.

## Processing

These three tables are not listed in architecture §7.1 but follow from §5.3 (no lost events on restart), §5.9 (WebSocket resume) and §12.1 (PostgreSQL-backed jobs).

| Table | Key columns |
|---|---|
| `jobs` | `id`, `kind`, `payload jsonb`, `status`, `attempts`, `run_after`, `locked_at`, `last_error` |
| `notifications` | `seq bigserial` PK, `kind` (WebSocket event name), `ref_id`, `created_at` |

`ingest_cursors` (above) is the third.

## Indexes

Start with these, then add from measured slow queries:

- `events (ts)`, `events (sensor_id, ts)`, `events (session_id)`, `events (command_id)`, `events (community_id)`, `events (asset_id)`
- `investigation_events (event_id)`
- `evidence_links (investigation_id)`
- `policy_executions (policy_id, started_at)`
- `notifications (seq)` is the primary key

## Write rules

- Insert `raw_events` and `events` in one transaction, before any job that correlates them.
- Deduplicate with `INSERT … ON CONFLICT (dedup_key) DO NOTHING`.
- Advance `ingest_cursors` in the same transaction as the events read from that offset.
