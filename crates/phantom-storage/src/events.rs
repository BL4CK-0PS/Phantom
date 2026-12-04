//! Canonical events: row mapping, insert with dedup, and reads.

use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use phantom_api_contracts::{Enrichment, Page, PcapRef};
use phantom_domain::{
    CanonicalEvent, EventSource, EventType, EvidenceType, NetworkInfo, ProcessInfo, Provenance, RuleInfo, SensorKind,
};
use serde_json::{Map, Value};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};

use crate::error::{corrupt, Result};
use crate::page::{into_page, TimeCursor};

#[derive(sqlx::FromRow)]
pub(crate) struct EventRow {
    id: String,
    schema_version: String,
    raw_event_id: String,
    sensor_id: String,
    sensor_kind: String,
    event_type: String,
    evidence_type: String,
    ts: DateTime<Utc>,
    source_time_raw: String,
    ingested_at: DateTime<Utc>,
    asset_id: Option<String>,
    session_id: Option<String>,
    command_id: Option<String>,
    network: Option<Json<NetworkInfo>>,
    process: Option<Json<ProcessInfo>>,
    rule: Option<Json<RuleInfo>>,
    data: Json<Map<String, Value>>,
    quality: Json<Map<String, Value>>,
    adapter_version: String,
    source_file: Option<String>,
    source_offset: Option<i64>,
    dedup_key: String,
}

impl TryFrom<EventRow> for CanonicalEvent {
    type Error = crate::StorageError;

    fn try_from(r: EventRow) -> Result<Self> {
        Ok(CanonicalEvent {
            source: EventSource {
                sensor: SensorKind::from_str(&r.sensor_kind).map_err(|_| corrupt("sensor_kind", &r.sensor_kind))?,
                sensor_id: r.sensor_id,
            },
            event_type: EventType::from_str(&r.event_type).map_err(|_| corrupt("event_type", &r.event_type))?,
            evidence_type: EvidenceType::from_str(&r.evidence_type)
                .map_err(|_| corrupt("evidence_type", &r.evidence_type))?,
            id: r.id,
            schema_version: r.schema_version,
            timestamp: r.ts,
            source_time_raw: r.source_time_raw,
            ingested_at: r.ingested_at,
            asset_id: r.asset_id,
            session_id: r.session_id,
            command_id: r.command_id,
            network: r.network.map(|j| j.0),
            process: r.process.map(|j| j.0),
            rule: r.rule.map(|j| j.0),
            data: r.data.0,
            quality: r.quality.0,
            provenance: Provenance {
                raw_event_ref: r.raw_event_id,
                adapter_version: r.adapter_version,
                source_file: r.source_file,
                source_offset: r.source_offset.and_then(|o| u64::try_from(o).ok()),
                dedup_key: r.dedup_key,
            },
        })
    }
}

pub(crate) fn convert(rows: Vec<EventRow>) -> Result<Vec<CanonicalEvent>> {
    rows.into_iter().map(CanonicalEvent::try_from).collect()
}

/// Inserts one event; `false` when its `dedup_key` already exists.
pub(crate) async fn insert_event(conn: &mut PgConnection, e: &CanonicalEvent) -> Result<bool> {
    let net = e.network.as_ref();
    let rule = e.rule.as_ref();
    let result = sqlx::query(
        "INSERT INTO events (id, schema_version, raw_event_id, sensor_id, sensor_kind, event_type, evidence_type,
            ts, source_time_raw, ingested_at, asset_id, session_id, command_id, community_id,
            src_ip, src_port, dst_ip, dst_port, proto, rule_id, rule_name, network, process, rule,
            data, quality, adapter_version, source_file, source_offset, dedup_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
            $15::inet, $16, $17::inet, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30)
         ON CONFLICT (dedup_key) DO NOTHING",
    )
    .bind(&e.id)
    .bind(&e.schema_version)
    .bind(&e.provenance.raw_event_ref)
    .bind(&e.source.sensor_id)
    .bind(e.source.sensor.as_str())
    .bind(e.event_type.as_str())
    .bind(e.evidence_type.as_str())
    .bind(e.timestamp)
    .bind(&e.source_time_raw)
    .bind(e.ingested_at)
    .bind(&e.asset_id)
    .bind(&e.session_id)
    .bind(&e.command_id)
    .bind(net.and_then(|n| n.community_id.as_deref()))
    .bind(net.and_then(|n| n.src_ip.as_deref()))
    .bind(net.and_then(|n| n.src_port).map(i32::from))
    .bind(net.and_then(|n| n.dst_ip.as_deref()))
    .bind(net.and_then(|n| n.dst_port).map(i32::from))
    .bind(net.and_then(|n| n.proto.as_deref()))
    .bind(rule.and_then(|r| r.id.as_deref()))
    .bind(rule.and_then(|r| r.name.as_deref()))
    .bind(net.map(Json))
    .bind(e.process.as_ref().map(Json))
    .bind(rule.map(Json))
    .bind(Json(&e.data))
    .bind(Json(&e.quality))
    .bind(&e.provenance.adapter_version)
    .bind(&e.provenance.source_file)
    .bind(e.provenance.source_offset.and_then(|o| i64::try_from(o).ok()))
    .bind(&e.provenance.dedup_key)
    .execute(&mut *conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    pub sensor: Option<SensorKind>,
    pub event_type: Option<EventType>,
    pub evidence_type: Option<EvidenceType>,
    pub session_id: Option<String>,
    pub asset_id: Option<String>,
    pub community_id: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

/// Newest first. Every filter is a bind parameter; no SQL is built from input.
pub async fn search(pool: &PgPool, f: &EventFilter, cursor: Option<&TimeCursor>, limit: i64) -> Result<Page<CanonicalEvent>> {
    let rows: Vec<EventRow> = sqlx::query_as(concat!(
        "SELECT ",
        event_columns!(),
        " FROM events e
          WHERE ($1::text IS NULL OR e.sensor_kind = $1)
            AND ($2::text IS NULL OR e.event_type = $2)
            AND ($3::text IS NULL OR e.evidence_type = $3)
            AND ($4::text IS NULL OR e.session_id = $4)
            AND ($5::text IS NULL OR e.asset_id = $5)
            AND ($6::text IS NULL OR e.community_id = $6)
            AND ($7::timestamptz IS NULL OR e.ts >= $7)
            AND ($8::timestamptz IS NULL OR e.ts < $8)
            AND ($9::timestamptz IS NULL OR (e.ts, e.id) < ($9, $10))
          ORDER BY e.ts DESC, e.id DESC
          LIMIT $11"
    ))
    .bind(f.sensor.map(SensorKind::as_str))
    .bind(f.event_type.map(EventType::as_str))
    .bind(f.evidence_type.map(EvidenceType::as_str))
    .bind(&f.session_id)
    .bind(&f.asset_id)
    .bind(&f.community_id)
    .bind(f.from)
    .bind(f.to)
    .bind(cursor.map(|c| c.at))
    .bind(cursor.map(|c| c.id.as_str()).unwrap_or(""))
    .bind(limit + 1)
    .fetch_all(pool)
    .await?;
    let events = convert(rows)?;
    Ok(into_page(events, limit, |e| TimeCursor { at: e.timestamp, id: e.id.clone() }.encode()))
}

pub async fn get(pool: &PgPool, id: &str) -> Result<Option<CanonicalEvent>> {
    let row: Option<EventRow> = sqlx::query_as(concat!("SELECT ", event_columns!(), " FROM events e WHERE e.id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(CanonicalEvent::try_from).transpose()
}

pub async fn by_ids(pool: &PgPool, ids: &[String]) -> Result<Vec<CanonicalEvent>> {
    let rows: Vec<EventRow> =
        sqlx::query_as(concat!("SELECT ", event_columns!(), " FROM events e WHERE e.id = ANY($1) ORDER BY e.ts, e.id"))
            .bind(ids)
            .fetch_all(pool)
            .await?;
    convert(rows)
}

/// The correlation work queue: events not yet correlated, oldest first.
pub async fn uncorrelated(pool: &PgPool, limit: i64) -> Result<Vec<CanonicalEvent>> {
    let rows: Vec<EventRow> = sqlx::query_as(concat!(
        "SELECT ",
        event_columns!(),
        " FROM events e WHERE e.correlated_at IS NULL ORDER BY e.ingested_at, e.id LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    convert(rows)
}

/// Already-correlated events that could link to `new_events` by a shared identifier,
/// or by destination inside `destination_window`. Capped at `limit`.
pub async fn link_candidates(
    pool: &PgPool,
    new_events: &[CanonicalEvent],
    destination_window: Duration,
    limit: i64,
) -> Result<Vec<CanonicalEvent>> {
    let mut commands = Vec::new();
    let mut sessions = Vec::new();
    let mut flows = Vec::new();
    let mut destinations = Vec::new();
    for e in new_events {
        commands.extend(e.command_id.clone());
        if let Some(s) = &e.session_id {
            sessions.push(format!("{}\u{1f}{s}", e.source.sensor));
        }
        if let Some(n) = &e.network {
            flows.extend(n.community_id.clone());
            // Canonical text, so it matches PostgreSQL's host(inet) output.
            if let (Some(ip), Some(port)) = (n.dst_ip.as_deref().and_then(|i| i.parse::<IpAddr>().ok()), n.dst_port) {
                destinations.push(format!("{ip}:{port}"));
            }
        }
    }
    let earliest = new_events.iter().map(|e| e.timestamp).min();
    let latest = new_events.iter().map(|e| e.timestamp).max();
    let (Some(earliest), Some(latest)) = (earliest, latest) else {
        return Ok(Vec::new());
    };

    let rows: Vec<EventRow> = sqlx::query_as(concat!(
        "SELECT ",
        event_columns!(),
        " FROM events e
          WHERE e.correlated_at IS NOT NULL
            AND (e.command_id = ANY($1)
              OR (e.sensor_kind || chr(31) || e.session_id) = ANY($2)
              OR e.community_id = ANY($3)
              OR (e.dst_ip IS NOT NULL AND e.ts BETWEEN $5 AND $6
                  AND (host(e.dst_ip) || ':' || e.dst_port) = ANY($4)))
          ORDER BY e.ts DESC
          LIMIT $7"
    ))
    .bind(&commands)
    .bind(&sessions)
    .bind(&flows)
    .bind(&destinations)
    .bind(earliest - destination_window)
    .bind(latest + destination_window)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    convert(rows)
}

pub async fn enrichments(pool: &PgPool, event_id: &str) -> Result<Vec<Enrichment>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        event_id: String,
        indicator: String,
        indicator_type: String,
        provider: String,
        matched: bool,
        misp_event_ids: Vec<String>,
        tags: Vec<String>,
        looked_up_at: DateTime<Utc>,
        expires_at: Option<DateTime<Utc>>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, event_id, indicator, indicator_type, provider, matched, misp_event_ids, tags, looked_up_at, expires_at
         FROM enrichments WHERE event_id = $1 ORDER BY looked_up_at DESC",
    )
    .bind(event_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Enrichment {
            id: r.id,
            event_id: r.event_id,
            indicator: r.indicator,
            indicator_type: r.indicator_type,
            provider: r.provider,
            matched: r.matched,
            misp_event_ids: r.misp_event_ids,
            tags: r.tags,
            looked_up_at: r.looked_up_at,
            expires_at: r.expires_at,
        })
        .collect())
}

/// Capture reference covering the event's flow and time, if Arkime has one.
pub async fn pcap_for(pool: &PgPool, event: &CanonicalEvent) -> Result<Option<PcapRef>> {
    let Some(cid) = event.community_id() else {
        return Ok(None);
    };
    let row: Option<(String, DateTime<Utc>, DateTime<Utc>, Option<String>)> = sqlx::query_as(
        "SELECT community_id, start_time, end_time, arkime_node FROM pcap_refs
         WHERE community_id = $1 AND start_time <= $2 AND end_time >= $2
         ORDER BY start_time DESC LIMIT 1",
    )
    .bind(cid)
    .bind(event.timestamp)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(community_id, start_time, end_time, arkime_node)| PcapRef { community_id, start_time, end_time, arkime_node }))
}

// ---------------------------------------------------------------------------
// MISP enrichment and Arkime references: writers.
// REVIEW(Kishanth): added by Dharshan (integration audit F11, F12). The tables and
// the read side above were already defined; these are the missing writers.
// ---------------------------------------------------------------------------

/// One MISP lookup result to attach to an event. Context, never evidence: it is
/// stored apart from the event and never changes it.
#[derive(Debug, Clone)]
pub struct NewEnrichment<'a> {
    pub event_id: &'a str,
    pub indicator: &'a str,
    pub indicator_type: &'a str,
    pub matched: bool,
    pub misp_event_ids: &'a [String],
    pub tags: &'a [String],
    pub looked_up_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Inserts an enrichment unless this event already has one for this indicator.
/// Returns whether a row was written.
pub async fn insert_enrichment(pool: &PgPool, e: &NewEnrichment<'_>) -> Result<bool> {
    let id = phantom_domain::ids::new_id(phantom_domain::ids::ENRICHMENT);
    let r = sqlx::query(
        "INSERT INTO enrichments (id, event_id, indicator, indicator_type, provider, matched, misp_event_ids, tags, looked_up_at, expires_at)
         SELECT $1, $2, $3, $4, 'misp', $5, $6, $7, $8, $9
         WHERE NOT EXISTS (SELECT 1 FROM enrichments WHERE event_id = $2 AND indicator = $3 AND provider = 'misp')",
    )
    .bind(&id)
    .bind(e.event_id)
    .bind(e.indicator)
    .bind(e.indicator_type)
    .bind(e.matched)
    .bind(e.misp_event_ids)
    .bind(e.tags)
    .bind(e.looked_up_at)
    .bind(e.expires_at)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// Network and file-integrity events (the latter for file-hash lookups; REVIEW(Kishanth))
/// ingested after `after` (keyset on `ingested_at, id`) and not before
/// `since`, oldest first. The caller extracts indicators; events without one are
/// simply passed over by the keyset, so they never block the queue.
pub async fn enrichment_candidates(
    pool: &PgPool,
    after: Option<(DateTime<Utc>, String)>,
    since: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<CanonicalEvent>> {
    let (after_ts, after_id) = match after {
        Some((t, id)) => (Some(t), Some(id)),
        None => (None, None),
    };
    let rows: Vec<EventRow> = sqlx::query_as(concat!(
        "SELECT ",
        event_columns!(),
        " FROM events e
         WHERE e.event_type IN ('network_attempt', 'firewall_block', 'ids_alert', 'network_flow', 'protocol_record', 'network_connection', 'file_integrity_change')
           AND e.ingested_at >= $3
           AND ($1::timestamptz IS NULL OR (e.ingested_at, e.id) > ($1, $2))
         ORDER BY e.ingested_at, e.id LIMIT $4"
    ))
    .bind(after_ts)
    .bind(after_id)
    .bind(since)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    convert(rows)
}

/// Records that Arkime may hold packets for `community_id` in `[start, end]`. One
/// row per flow: an overlapping row is widened instead of duplicated.
pub async fn upsert_pcap_ref(
    pool: &PgPool,
    community_id: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    arkime_node: Option<&str>,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE pcap_refs SET start_time = LEAST(start_time, $2), end_time = GREATEST(end_time, $3)
         WHERE id = (SELECT id FROM pcap_refs WHERE community_id = $1 AND start_time <= $3 AND end_time >= $2
                     AND arkime_node IS NOT DISTINCT FROM $4 ORDER BY start_time LIMIT 1 FOR UPDATE)",
    )
    .bind(community_id)
    .bind(start)
    .bind(end)
    .bind(arkime_node)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        sqlx::query("INSERT INTO pcap_refs (id, community_id, start_time, end_time, arkime_node) VALUES ($1, $2, $3, $4, $5)")
            .bind(phantom_domain::ids::new_id(phantom_domain::ids::PCAP_REF))
            .bind(community_id)
            .bind(start)
            .bind(end)
            .bind(arkime_node)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}
