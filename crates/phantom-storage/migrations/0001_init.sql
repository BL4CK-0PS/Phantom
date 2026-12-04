-- PHANTOM schema v1. Reference: docs/reference/data-model.md.
-- IDs are prefixed ULID strings. Times are timestamptz (UTC). Enum-like text
-- columns carry CHECK constraints so bad values fail at the database too.

-- Users of the dashboard ---------------------------------------------------------

CREATE TABLE users (
    id            text PRIMARY KEY,
    username      text NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 64),
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('analyst', 'admin')),
    disabled      boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Environment ----------------------------------------------------------------------

CREATE TABLE organizations (
    id         text PRIMARY KEY,
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE assets (
    id         text PRIMARY KEY,
    org_id     text REFERENCES organizations (id),
    kind       text NOT NULL CHECK (kind IN ('host', 'service', 'decoy')),
    name       text NOT NULL,
    address    inet,
    profile    text,
    state      text,
    -- Only synthetic assets may ever be an action target (controller safety guard).
    synthetic  boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE identities (
    id                  text PRIMARY KEY,
    org_id              text REFERENCES organizations (id),
    username            text NOT NULL,
    display_name        text,
    -- Never store a real credential.
    is_decoy_credential boolean NOT NULL DEFAULT true
);

CREATE TABLE asset_relationships (
    id            text PRIMARY KEY,
    from_asset_id text NOT NULL REFERENCES assets (id),
    to_asset_id   text NOT NULL REFERENCES assets (id),
    kind          text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE firewall_profiles (
    id          text NOT NULL,
    version     integer NOT NULL CHECK (version > 0),
    name        text NOT NULL,
    target_kind text NOT NULL CHECK (target_kind IN ('vm', 'container')),
    rules       jsonb NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id, version)
);

-- Sensors and evidence -------------------------------------------------------------

CREATE TABLE sensors (
    id              text PRIMARY KEY,
    kind            text NOT NULL CHECK (kind IN ('blackspider', 'suricata', 'zeek', 'wazuh', 'osquery', 'falco', 'sysmon')),
    instance_name   text,
    host_asset_id   text REFERENCES assets (id),
    adapter_version text,
    registered_at   timestamptz NOT NULL DEFAULT now(),
    last_event_at   timestamptz
);

CREATE TABLE sensor_health (
    sensor_id     text NOT NULL REFERENCES sensors (id),
    observed_at   timestamptz NOT NULL,
    status        text NOT NULL CHECK (status IN ('ok', 'degraded', 'down', 'unknown')),
    last_event_at timestamptz,
    capture_drops bigint,
    details       jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (sensor_id, observed_at)
);

CREATE TABLE ingest_cursors (
    sensor_id     text NOT NULL REFERENCES sensors (id),
    source_file   text NOT NULL,
    file_identity text NOT NULL,
    byte_offset   bigint NOT NULL CHECK (byte_offset >= 0),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (sensor_id, source_file)
);

CREATE TABLE raw_events (
    id                text PRIMARY KEY,
    sensor_id         text NOT NULL REFERENCES sensors (id),
    received_at       timestamptz NOT NULL DEFAULT now(),
    source_file       text NOT NULL,
    source_offset     bigint NOT NULL,
    payload           jsonb NOT NULL,
    payload_sha256    text NOT NULL,
    validation_status text NOT NULL CHECK (validation_status IN ('accepted', 'quarantined')),
    quarantine_reason text,
    CHECK ((validation_status = 'quarantined') = (quarantine_reason IS NOT NULL))
);

CREATE INDEX raw_events_quarantined ON raw_events (received_at) WHERE validation_status = 'quarantined';

CREATE TABLE events (
    id              text PRIMARY KEY,
    schema_version  text NOT NULL,
    raw_event_id    text NOT NULL REFERENCES raw_events (id),
    sensor_id       text NOT NULL REFERENCES sensors (id),
    sensor_kind     text NOT NULL,
    event_type      text NOT NULL,
    evidence_type   text NOT NULL CHECK (evidence_type IN ('observed', 'inferred', 'predicted')),
    ts              timestamptz NOT NULL,
    source_time_raw text NOT NULL,
    ingested_at     timestamptz NOT NULL DEFAULT now(),
    asset_id        text,
    session_id      text,
    command_id      text,
    community_id    text,
    src_ip          inet,
    src_port        integer CHECK (src_port BETWEEN 0 AND 65535),
    dst_ip          inet,
    dst_port        integer CHECK (dst_port BETWEEN 0 AND 65535),
    proto           text,
    rule_id         text,
    rule_name       text,
    network         jsonb,
    process         jsonb,
    rule            jsonb,
    data            jsonb NOT NULL DEFAULT '{}',
    quality         jsonb NOT NULL DEFAULT '{}',
    adapter_version text NOT NULL,
    source_file     text,
    source_offset   bigint,
    dedup_key       text NOT NULL UNIQUE,
    -- NULL until the worker has correlated the event: the correlation work queue.
    correlated_at   timestamptz,
    -- Defense in depth for evidence semantics (also enforced by NormalizedEvent::validate).
    CHECK ((event_type = 'tactic_prediction') = (evidence_type = 'predicted')),
    CHECK ((event_type = 'behavior_detection') = (evidence_type = 'inferred'))
);

CREATE INDEX events_ts ON events (ts DESC, id DESC);
CREATE INDEX events_sensor_ts ON events (sensor_id, ts);
CREATE INDEX events_session ON events (session_id) WHERE session_id IS NOT NULL;
CREATE INDEX events_command ON events (command_id) WHERE command_id IS NOT NULL;
CREATE INDEX events_community ON events (community_id) WHERE community_id IS NOT NULL;
CREATE INDEX events_asset ON events (asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX events_destination ON events (dst_ip, dst_port, ts) WHERE dst_ip IS NOT NULL;
CREATE INDEX events_uncorrelated ON events (ingested_at, id) WHERE correlated_at IS NULL;

CREATE TABLE sessions (
    id                  text PRIMARY KEY,
    sensor_id           text NOT NULL REFERENCES sensors (id),
    external_session_id text NOT NULL,
    src_ip              inet,
    started_at          timestamptz NOT NULL,
    ended_at            timestamptz NOT NULL,
    asset_id            text,
    event_count         integer NOT NULL DEFAULT 0,
    UNIQUE (sensor_id, external_session_id)
);

CREATE TABLE enrichments (
    id             text PRIMARY KEY,
    event_id       text NOT NULL REFERENCES events (id),
    indicator      text NOT NULL,
    indicator_type text NOT NULL,
    provider       text NOT NULL CHECK (provider IN ('misp')),
    matched        boolean NOT NULL,
    misp_event_ids text[] NOT NULL DEFAULT '{}',
    tags           text[] NOT NULL DEFAULT '{}',
    looked_up_at   timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz
);

CREATE INDEX enrichments_event ON enrichments (event_id);

CREATE TABLE pcap_refs (
    id           text PRIMARY KEY,
    community_id text NOT NULL,
    start_time   timestamptz NOT NULL,
    end_time     timestamptz NOT NULL CHECK (end_time >= start_time),
    arkime_node  text,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX pcap_refs_community ON pcap_refs (community_id);

-- Investigations -------------------------------------------------------------------

CREATE TABLE investigations (
    id         text PRIMARY KEY,
    title      text NOT NULL,
    status     text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    -- What started it: 'session:<sensor>:<id>' or 'event:<event id>'.
    seed_key   text NOT NULL,
    preserved  boolean NOT NULL DEFAULT false,
    -- TRUE when evidence changed since the last risk assessment: the risk work queue.
    risk_dirty boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    closed_at  timestamptz
);

-- At most one open investigation per seed, so retries never duplicate one.
CREATE UNIQUE INDEX investigations_open_seed ON investigations (seed_key) WHERE status = 'open';
CREATE INDEX investigations_dirty ON investigations (updated_at) WHERE risk_dirty;
CREATE INDEX investigations_created ON investigations (created_at DESC, id DESC);

CREATE TABLE investigation_events (
    investigation_id text NOT NULL REFERENCES investigations (id),
    event_id         text NOT NULL REFERENCES events (id),
    added_at         timestamptz NOT NULL DEFAULT now(),
    reason           text NOT NULL,
    PRIMARY KEY (investigation_id, event_id)
);

CREATE INDEX investigation_events_event ON investigation_events (event_id);

CREATE TABLE evidence_links (
    id                   text PRIMARY KEY,
    investigation_id     text NOT NULL REFERENCES investigations (id),
    from_kind            text NOT NULL,
    from_id              text NOT NULL,
    to_kind              text NOT NULL,
    to_id                text NOT NULL,
    relation             text NOT NULL,
    method               text NOT NULL CHECK (method IN ('same_command', 'same_session', 'community_id', 'destination_time_window')),
    confidence           double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    supporting_event_ids text[] NOT NULL,
    interval_start       timestamptz NOT NULL,
    interval_end         timestamptz NOT NULL CHECK (interval_end >= interval_start),
    limitations          text,
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (investigation_id, from_kind, from_id, to_kind, to_id, relation)
);

CREATE TABLE risk_assessments (
    id                 text PRIMARY KEY,
    investigation_id   text NOT NULL REFERENCES investigations (id),
    -- Risk and confidence are separate columns and are never combined.
    score              double precision NOT NULL CHECK (score >= 0),
    level              text NOT NULL CHECK (level IN ('low', 'medium', 'high', 'critical')),
    confidence         double precision NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    confidence_tier    text NOT NULL,
    rules_version      text NOT NULL,
    contributions      jsonb NOT NULL,
    confidence_factors jsonb NOT NULL,
    assessed_at        timestamptz NOT NULL
);

CREATE INDEX risk_assessments_latest ON risk_assessments (investigation_id, assessed_at DESC);

-- Control and audit ----------------------------------------------------------------

CREATE TABLE policies (
    id             text NOT NULL,
    version        integer NOT NULL CHECK (version > 0),
    name           text NOT NULL,
    condition      jsonb NOT NULL,
    action_type    text NOT NULL,
    action         jsonb NOT NULL,
    cooldown_secs  bigint NOT NULL CHECK (cooldown_secs >= 0),
    max_executions integer NOT NULL CHECK (max_executions > 0),
    enabled        boolean NOT NULL,
    created_by     text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (id, version)
);

CREATE TABLE policy_executions (
    id                  text PRIMARY KEY,
    policy_id           text NOT NULL,
    policy_version      integer NOT NULL,
    investigation_id    text NOT NULL REFERENCES investigations (id),
    idempotency_key     text NOT NULL UNIQUE,
    trigger_event_ids   text[] NOT NULL,
    action_type         text,
    target_ref          text,
    action              jsonb,
    status              text NOT NULL CHECK (status IN ('pending', 'rejected', 'executing', 'success', 'failed', 'uncertain')),
    safety_result       jsonb NOT NULL DEFAULT '{}',
    receipt             jsonb,
    verification_result jsonb NOT NULL DEFAULT '{}',
    started_at          timestamptz NOT NULL DEFAULT now(),
    finished_at         timestamptz,
    FOREIGN KEY (policy_id, policy_version) REFERENCES policies (id, version)
);

CREATE INDEX policy_executions_policy ON policy_executions (policy_id, started_at);
CREATE INDEX policy_executions_started ON policy_executions (started_at DESC, id DESC);

CREATE TABLE firewall_state (
    asset_id                text PRIMARY KEY REFERENCES assets (id),
    profile_id              text,
    profile_version         integer,
    applied_by_execution_id text REFERENCES policy_executions (id),
    verified_at             timestamptz,
    verification            jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE audit_records (
    id      text PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    actor   text NOT NULL,
    action  text NOT NULL,
    target  text NOT NULL,
    details jsonb NOT NULL DEFAULT '{}'
);

CREATE INDEX audit_records_at ON audit_records (at DESC, id DESC);

-- Append-only, whatever role connects. Grants can tighten this further in deployment.
CREATE FUNCTION phantom_audit_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_records is append-only';
END;
$$;

CREATE TRIGGER audit_records_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_records
    FOR EACH ROW EXECUTE FUNCTION phantom_audit_append_only();

CREATE TRIGGER audit_records_no_truncate
    BEFORE TRUNCATE ON audit_records
    FOR EACH STATEMENT EXECUTE FUNCTION phantom_audit_append_only();

-- Processing -----------------------------------------------------------------------

-- WebSocket notifications; clients resume with GET /notifications?after_seq=.
CREATE TABLE notifications (
    seq        bigserial PRIMARY KEY,
    kind       text NOT NULL,
    ref        jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
