//! Read models for the dashboard: sensors, sessions and the overview.

use chrono::{DateTime, Duration, Utc};
use phantom_api_contracts::{DashboardOverview, Page, SensorHealthRecord, SensorStatus, SensorSummary, SessionSummary};
use phantom_domain::SensorKind;
use serde_json::{json, Value};
use std::str::FromStr;
use sqlx::PgPool;

use crate::error::{corrupt, Result};
use crate::page::{into_page, TimeCursor};

fn status(s: Option<&str>) -> Result<SensorStatus> {
    match s {
        None => Ok(SensorStatus::Unknown),
        Some(s) => SensorStatus::parse(s).ok_or_else(|| corrupt("sensor status", s)),
    }
}

pub async fn sensors(pool: &PgPool) -> Result<Vec<SensorSummary>> {
    let rows: Vec<(String, String, Option<String>, Option<String>, Option<DateTime<Utc>>, Option<String>, Option<DateTime<Utc>>)> =
        sqlx::query_as(
            "SELECT s.id, s.kind, s.instance_name, s.adapter_version, s.last_event_at, h.status, h.observed_at
             FROM sensors s
             LEFT JOIN LATERAL (
                SELECT status, observed_at FROM sensor_health sh
                WHERE sh.sensor_id = s.id ORDER BY observed_at DESC LIMIT 1
             ) h ON true
             ORDER BY s.id",
        )
        .fetch_all(pool)
        .await?;
    rows.into_iter()
        .map(|(id, kind, instance_name, adapter_version, last_event_at, st, last_health_at)| {
            Ok(SensorSummary {
                kind: SensorKind::from_str(&kind).map_err(|_| corrupt("sensor kind", &kind))?,
                status: status(st.as_deref())?,
                id,
                instance_name,
                adapter_version,
                last_event_at,
                last_health_at,
            })
        })
        .collect()
}

pub async fn sensor_health(pool: &PgPool, sensor_id: &str, limit: i64) -> Result<Vec<SensorHealthRecord>> {
    let rows: Vec<(String, DateTime<Utc>, String, Option<DateTime<Utc>>, Option<i64>, Value)> = sqlx::query_as(
        "SELECT sensor_id, observed_at, status, last_event_at, capture_drops, details FROM sensor_health
         WHERE sensor_id = $1 ORDER BY observed_at DESC LIMIT $2",
    )
    .bind(sensor_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(sensor_id, observed_at, st, last_event_at, capture_drops, details)| {
            Ok(SensorHealthRecord { status: status(Some(&st))?, sensor_id, observed_at, last_event_at, capture_drops, details })
        })
        .collect()
}

/// For sensor adapters that can report health (e.g. Suricata capture stats).
pub async fn record_sensor_health(pool: &PgPool, r: &SensorHealthRecord) -> Result<()> {
    let mut tx = pool.begin().await?;
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT status FROM sensor_health WHERE sensor_id = $1 ORDER BY observed_at DESC LIMIT 1",
    )
    .bind(&r.sensor_id)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO sensor_health (sensor_id, observed_at, status, last_event_at, capture_drops, details)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(&r.sensor_id)
    .bind(r.observed_at)
    .bind(r.status.as_str())
    .bind(r.last_event_at)
    .bind(r.capture_drops)
    .bind(&r.details)
    .execute(&mut *tx)
    .await?;
    if previous.as_deref() != Some(r.status.as_str()) {
        crate::notify::notify(
            &mut tx,
            phantom_api_contracts::notification_kind::SENSOR_HEALTH_CHANGED,
            json!({ "sensor_id": r.sensor_id }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn sessions(pool: &PgPool, cursor: Option<&TimeCursor>, limit: i64) -> Result<Page<SessionSummary>> {
    let rows: Vec<(String, String, String, Option<String>, DateTime<Utc>, DateTime<Utc>, Option<String>, i32)> =
        sqlx::query_as(
            "SELECT id, sensor_id, external_session_id, host(src_ip), started_at, ended_at, asset_id, event_count
             FROM sessions
             WHERE ($1::timestamptz IS NULL OR (started_at, id) < ($1, $2))
             ORDER BY started_at DESC, id DESC LIMIT $3",
        )
        .bind(cursor.map(|c| c.at))
        .bind(cursor.map(|c| c.id.as_str()).unwrap_or(""))
        .bind(limit + 1)
        .fetch_all(pool)
        .await?;
    let items: Vec<SessionSummary> = rows
        .into_iter()
        .map(|(id, sensor_id, external_session_id, src_ip, started_at, ended_at, asset_id, event_count)| SessionSummary {
            id,
            sensor_id,
            external_session_id,
            src_ip,
            started_at,
            ended_at,
            asset_id,
            event_count,
        })
        .collect();
    Ok(into_page(items, limit, |s| TimeCursor { at: s.started_at, id: s.id.clone() }.encode()))
}

pub async fn overview(pool: &PgPool, now: DateTime<Utc>) -> Result<DashboardOverview> {
    let since = now - Duration::hours(24);
    let (events_last_24h, quarantined_last_24h, open_investigations): (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM events WHERE ingested_at >= $1),
            (SELECT count(*) FROM raw_events WHERE validation_status = 'quarantined' AND received_at >= $1),
            (SELECT count(*) FROM investigations WHERE status = 'open')",
    )
    .bind(since)
    .fetch_one(pool)
    .await?;
    Ok(DashboardOverview {
        events_last_24h,
        quarantined_last_24h,
        open_investigations,
        actions_last_24h: crate::control::count_executions_since(pool, since).await?,
        sensors: sensors(pool).await?,
        active_investigations: crate::investigations::active(pool, 10).await?,
    })
}
