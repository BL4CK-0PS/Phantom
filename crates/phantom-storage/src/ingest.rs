//! Ingestion writes: raw records, deduplicated events, sessions and the read cursor
//! commit in one transaction, so a restart neither loses nor repeats a line.

use chrono::{DateTime, Utc};
use phantom_api_contracts::notification_kind;
use phantom_domain::ids::{new_id, SESSION};
use phantom_domain::{CanonicalEvent, SensorKind};
use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};

use crate::error::{Result, StorageError};
use crate::events::insert_event;
use crate::notify::notify;

#[derive(Debug, Clone, Copy)]
pub struct SensorRegistration<'a> {
    pub id: &'a str,
    pub kind: SensorKind,
    pub adapter_version: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCursor {
    pub file_identity: String,
    pub byte_offset: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawEventInsert {
    pub id: String,
    pub source_offset: u64,
    pub payload: Value,
    pub payload_sha256: String,
    /// `Some` quarantines the record with this reason.
    pub quarantine_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IngestBatch {
    pub source_file: String,
    pub cursor: StoredCursor,
    pub raws: Vec<RawEventInsert>,
    /// Events must reference raws of this batch through `provenance.raw_event_ref`.
    pub events: Vec<CanonicalEvent>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IngestStats {
    pub raw: usize,
    pub quarantined: usize,
    pub inserted: usize,
    pub duplicates: usize,
}

pub async fn get_cursor(pool: &PgPool, sensor_id: &str, source_file: &str) -> Result<Option<StoredCursor>> {
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT file_identity, byte_offset FROM ingest_cursors WHERE sensor_id = $1 AND source_file = $2")
            .bind(sensor_id)
            .bind(source_file)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(file_identity, off)| StoredCursor { file_identity, byte_offset: u64::try_from(off).unwrap_or(0) }))
}

pub async fn commit_batch(
    pool: &PgPool,
    sensor: SensorRegistration<'_>,
    batch: &IngestBatch,
    now: DateTime<Utc>,
) -> Result<IngestStats> {
    let mut tx = pool.begin().await?;
    register_sensor(&mut tx, sensor).await?;

    let mut stats = IngestStats::default();
    for raw in &batch.raws {
        let status = if raw.quarantine_reason.is_some() { "quarantined" } else { "accepted" };
        sqlx::query(
            "INSERT INTO raw_events (id, sensor_id, received_at, source_file, source_offset, payload, payload_sha256,
                validation_status, quarantine_reason)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&raw.id)
        .bind(sensor.id)
        .bind(now)
        .bind(&batch.source_file)
        .bind(i64::try_from(raw.source_offset).unwrap_or(i64::MAX))
        .bind(&raw.payload)
        .bind(&raw.payload_sha256)
        .bind(status)
        .bind(&raw.quarantine_reason)
        .execute(&mut *tx)
        .await?;
        stats.raw += 1;
        if raw.quarantine_reason.is_some() {
            stats.quarantined += 1;
        }
    }

    let mut latest_event: Option<DateTime<Utc>> = None;
    for e in &batch.events {
        if e.source.sensor_id != sensor.id || e.source.sensor != sensor.kind {
            return Err(StorageError::Conflict(format!("event {} is not from sensor {}", e.id, sensor.id)));
        }
        if insert_event(&mut tx, e).await? {
            stats.inserted += 1;
            upsert_session(&mut tx, e).await?;
            notify(&mut tx, notification_kind::EVENT_INGESTED, json!({ "event_id": e.id })).await?;
            latest_event = latest_event.max(Some(e.timestamp));
        } else {
            stats.duplicates += 1;
        }
    }

    sqlx::query(
        "UPDATE sensors SET last_event_at = GREATEST(last_event_at, $2) WHERE id = $1 AND $2::timestamptz IS NOT NULL",
    )
    .bind(sensor.id)
    .bind(latest_event)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO ingest_cursors (sensor_id, source_file, file_identity, byte_offset, updated_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (sensor_id, source_file) DO UPDATE
           SET file_identity = EXCLUDED.file_identity, byte_offset = EXCLUDED.byte_offset, updated_at = EXCLUDED.updated_at",
    )
    .bind(sensor.id)
    .bind(&batch.source_file)
    .bind(&batch.cursor.file_identity)
    .bind(i64::try_from(batch.cursor.byte_offset).unwrap_or(i64::MAX))
    .bind(now)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(stats)
}

/// Registers a sensor without ingesting anything, so its health can be recorded
/// before its first record arrives (e.g. its log file is missing). Same kind lock
/// as [`commit_batch`].
///
/// REVIEW(Kishanth): added by Dharshan for sensor health (integration audit F5).
pub async fn ensure_sensor(pool: &PgPool, sensor: SensorRegistration<'_>) -> Result<()> {
    let mut conn = pool.acquire().await?;
    register_sensor(&mut conn, sensor).await
}

/// Creates the sensor on first sight. A sensor ID may never change kind.
async fn register_sensor(conn: &mut PgConnection, sensor: SensorRegistration<'_>) -> Result<()> {
    let kind: String = sqlx::query_scalar(
        "INSERT INTO sensors (id, kind, adapter_version) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET adapter_version = EXCLUDED.adapter_version
         RETURNING kind",
    )
    .bind(sensor.id)
    .bind(sensor.kind.as_str())
    .bind(sensor.adapter_version)
    .fetch_one(&mut *conn)
    .await?;
    if kind != sensor.kind.as_str() {
        return Err(StorageError::Conflict(format!(
            "sensor {} is registered as {kind}, not {}",
            sensor.id, sensor.kind
        )));
    }
    Ok(())
}

async fn upsert_session(conn: &mut PgConnection, e: &CanonicalEvent) -> Result<()> {
    let Some(session) = &e.session_id else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO sessions (id, sensor_id, external_session_id, src_ip, started_at, ended_at, asset_id, event_count)
         VALUES ($1, $2, $3, $4::inet, $5, $5, $6, 1)
         ON CONFLICT (sensor_id, external_session_id) DO UPDATE SET
           started_at = LEAST(sessions.started_at, EXCLUDED.started_at),
           ended_at = GREATEST(sessions.ended_at, EXCLUDED.ended_at),
           src_ip = COALESCE(sessions.src_ip, EXCLUDED.src_ip),
           asset_id = COALESCE(sessions.asset_id, EXCLUDED.asset_id),
           event_count = sessions.event_count + 1",
    )
    .bind(new_id(SESSION))
    .bind(&e.source.sensor_id)
    .bind(session)
    .bind(e.network.as_ref().and_then(|n| n.src_ip.as_deref()))
    .bind(e.timestamp)
    .bind(&e.asset_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}
