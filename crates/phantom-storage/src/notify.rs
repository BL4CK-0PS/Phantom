//! Notifications for the WebSocket and for `GET /notifications?after_seq=`.

use chrono::{DateTime, Utc};
use phantom_api_contracts::{Notification, Page};
use serde_json::{Map, Value};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};

use crate::error::Result;

pub(crate) async fn notify(conn: &mut PgConnection, kind: &str, reference: Value) -> Result<()> {
    sqlx::query("INSERT INTO notifications (kind, ref) VALUES ($1, $2)")
        .bind(kind)
        .bind(reference)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Oldest first. `next_cursor` is the last `seq` when more may follow.
pub async fn after(pool: &PgPool, after_seq: i64, limit: i64) -> Result<Page<Notification>> {
    let rows: Vec<(i64, String, Json<Map<String, Value>>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT seq, kind, ref, created_at FROM notifications WHERE seq > $1 ORDER BY seq LIMIT $2",
    )
    .bind(after_seq)
    .bind(limit + 1)
    .fetch_all(pool)
    .await?;
    let items: Vec<Notification> = rows
        .into_iter()
        .map(|(seq, kind, reference, at)| Notification { seq, kind, reference: reference.0, at })
        .collect();
    Ok(crate::page::into_page(items, limit, |n| n.seq.to_string()))
}

pub async fn latest_seq(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM notifications").fetch_one(pool).await?)
}
