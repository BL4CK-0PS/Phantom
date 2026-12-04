# Data model (PostgreSQL)

Reference for PHANTOM's tables and key columns. Expands [architecture §7](../PHANTOM_Complete_Architecture.md#7-data-storage-design).

**Owner:** Kishanth. **Status:** implemented in `crates/phantom-storage/migrations/0001_init.sql`. The migration is the final word; this page summarizes it. Migrations run at start-up of `phantom-worker` and `phantom-api` (sqlx `migrate!`).

Conventions: primary keys are prefixed ULID strings (`evt_…`, `inv_…`); timestamps are `timestamptz` in UTC; IP addresses use `inet`; sensor-specific detail goes in `jsonb`. Enum-like `text` columns carry `CHECK` constraints, so a bad value fails in the database as well as in Rust.

## Users

| Table | Key columns |
|---|---|
| `users` | `id`, `username` **unique** (1–64 chars), `password_hash` (Argon2id PHC string), `role` (`analyst`, `admin`), `disabled`, `created_at` |

Dashboard sessions live in `tower_sessions.session`, created by the session store's own migration when `phantom-api` starts.

## Environment

| Table | Key columns |
|---|---|
| `organizations` | `id`, `name`, `created_at` |
| `assets` | `id`, `org_id` → organizations, `kind` (`host`, `service`, `decoy`), `name`, `address inet`, `profile`, `state`, `synthetic bool` (default true), `created_at` |
| `identities` | `id`, `org_id`, `username`, `display_name`, `is_decoy_credential bool`. Never store a real credential. |
| `asset_relationships` | `id`, `from_asset_id`, `to_asset_id`, `kind`, `created_at` |
| `firewall_profiles` | (`id`, `version`) PK, `name`, `target_kind` (`vm`, `container`), `rules jsonb`, `created_by`, `created_at` |
| `firewall_state` | `asset_id` PK, `profile_id`, `profile_version`, `applied_by_execution_id`, `verified_at`, `verification jsonb` |

Only assets with `synthetic = true` can be an action target; the controller refuses any other.

## Sensors and evidence

| Table | Key columns |
|---|---|
| `sensors` | `id`, `kind` (`blackspider`, `suricata`, `zeek`, `wazuh`, `osquery`, `falco`, `sysmon`), `instance_name`, `host_asset_id`, `adapter_version`, `registered_at`, `last_event_at`. A sensor's `kind` cannot change once registered. |
| `sensor_health` | (`sensor_id`, `observed_at`) PK, `status` (`ok`, `degraded`, `down`, `unknown`), `last_event_at`, `capture_drops`, `details jsonb` |
| `ingest_cursors` | (`sensor_id`, `source_file`) PK, `file_identity` (SHA-256 of the file's first line), `byte_offset`, `updated_at` |
| `raw_events` | `id`, `sensor_id`, `received_at`, `source_file`, `source_offset`, `payload jsonb`, `payload_sha256`, `validation_status` (`accepted`, `quarantined`), `quarantine_reason` (set if and only if quarantined) |
| `events` | `id`, `schema_version`, `raw_event_id` → raw_events, `sensor_id`, `sensor_kind`, `event_type`, `evidence_type`, `ts`, `source_time_raw`, `ingested_at`, `asset_id`, `session_id`, `command_id`, `community_id`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `rule_id`, `rule_name`, `network`/`process`/`rule`/`data`/`quality jsonb`, `adapter_version`, `source_file`, `source_offset`, `dedup_key` **unique**, `correlated_at` |
| `sessions` | `id`, `sensor_id`, `external_session_id`, `src_ip`, `started_at`, `ended_at`, `asset_id`, `event_count`; unique (`sensor_id`, `external_session_id`) |
| `enrichments` | `id`, `event_id` → events, `indicator`, `indicator_type`, `provider` (`misp`), `matched bool`, `misp_event_ids text[]`, `tags text[]`, `looked_up_at`, `expires_at` |
| `pcap_refs` | `id`, `community_id`, `start_time`, `end_time`, `arkime_node`, `created_at` |

`events` has two `CHECK` constraints for evidence semantics: `tactic_prediction` ⇔ `predicted`, and `behavior_detection` ⇔ `inferred`. Field meanings are in the [event schema](event-schema.md).

## Investigations

| Table | Key columns |
|---|---|
| `investigations` | `id`, `title`, `status` (`open`, `closed`), `seed_key`, `preserved`, `risk_dirty`, `created_at`, `updated_at`, `closed_at` |
| `investigation_events` | (`investigation_id`, `event_id`) PK, `added_at`, `reason` |
| `evidence_links` | `id`, `investigation_id`, `from_kind`, `from_id`, `to_kind`, `to_id`, `relation`, `method` (`same_command`, `same_session`, `community_id`, `destination_time_window`), `confidence double precision` (0–1), `supporting_event_ids text[]`, `interval_start`, `interval_end`, `limitations`, `created_at`; unique per (investigation, from, to, relation) |
| `risk_assessments` | `id`, `investigation_id`, `score`, `level`, `confidence`, `confidence_tier`, `rules_version`, `contributions jsonb` (rule → evidence IDs), `confidence_factors jsonb`, `assessed_at` |

- `seed_key` is what started the investigation: `session:<sensor>:<id>` or `event:<event id>`. A partial unique index allows only one **open** investigation per seed, so retries never create a duplicate.
- Investigations are never merged automatically. A link that would join two investigations is reported, not stored.
- When the same pair of events is linked again, a stronger method replaces a weaker one.
- Risk and confidence are separate columns and are never combined into one.
- The link interval is two `timestamptz` columns, not a `tstzrange`, to keep the queries plain. Scores use `double precision`, not `numeric`, because they are computed values rounded in Rust and never summed as money.

## Control and audit

| Table | Key columns |
|---|---|
| `policies` | (`id`, `version`) PK, `name`, `condition jsonb`, `action_type`, `action jsonb` (the typed `ActionSpec`), `cooldown_secs`, `max_executions`, `enabled`, `created_by`, `created_at` |
| `policy_executions` | `id`, (`policy_id`, `policy_version`) → policies, `investigation_id`, `idempotency_key` **unique**, `trigger_event_ids text[]`, `action_type`, `target_ref`, `action jsonb` (resolved), `status` (`pending`, `rejected`, `executing`, `success`, `failed`, `uncertain`), `safety_result jsonb`, `receipt jsonb`, `verification_result jsonb`, `started_at`, `finished_at` |
| `audit_records` | `id`, `at`, `actor`, `action`, `target`, `details jsonb` |

- Editing a policy inserts a new version; the newest version is the one in force.
- The idempotency key is SHA-256 over policy ID, version, investigation, action kind and target. A refusal is recorded once, under its own key over the refusal reason.
- `audit_records` is append-only. Triggers raise an error on `UPDATE`, `DELETE` and `TRUNCATE` for every role. Deployments can also withhold those grants.

## Processing

| Table / column | Purpose |
|---|---|
| `events.correlated_at IS NULL` | Correlation work queue (partial index `events_uncorrelated`) |
| `investigations.risk_dirty` | Risk work queue: set when evidence changes, cleared when a new assessment is saved |
| `notifications` | `seq bigserial` PK, `kind` (WebSocket message type), `ref jsonb`, `created_at`; clients resume with `GET /notifications?after_seq=` |
| `ingest_cursors` | Restart-safe read position per source file |

These work-queue columns replace the `jobs` table the earlier draft proposed. The worker is a single loop, so it needs no job locking. If more workers are added later, they should claim rows with `FOR UPDATE SKIP LOCKED`.

## Indexes

Event queries use `events (ts DESC, id DESC)` for keyset pagination, plus `(sensor_id, ts)` and partial indexes on `session_id`, `command_id`, `community_id`, `asset_id`, `(dst_ip, dst_port, ts)` and the uncorrelated queue. Others:

- `investigation_events (event_id)`
- `investigations (created_at DESC, id DESC)` and the open-seed and dirty partial indexes
- `risk_assessments (investigation_id, assessed_at DESC)`
- `policy_executions (policy_id, started_at)` and `(started_at DESC, id DESC)`
- `audit_records (at DESC, id DESC)`

Add more only from measured slow queries.

## Write rules

- `commit_batch` writes one transaction per batch: sensor registration, `raw_events`, `events`, session upserts, `event.ingested` notifications and the cursor advance. A failed batch leaves nothing behind, cursor included.
- Deduplicate with `INSERT … ON CONFLICT (dedup_key) DO NOTHING`.
- Every query is a static SQL string with bind parameters. Optional filters use `($n::text IS NULL OR col = $n)`, never string building.
