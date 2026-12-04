//! Investigations, membership, evidence links and risk assessments.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use phantom_api_contracts::{notification_kind, InvestigationSummary, Page};
use phantom_correlation::{AssignmentPlan, Target};
use phantom_domain::ids::{new_id, INVESTIGATION, LINK};
use phantom_domain::investigation::{
    CorrelationMethod, EvidenceLink, InvestigationStatus, NodeKind, Relation,
};
use phantom_domain::risk::{ConfidenceTier, RiskAssessment, RiskLevel, RuleContribution};
use phantom_domain::{CanonicalEvent, EventType};
use serde_json::json;
use sqlx::types::Json;
use sqlx::PgPool;

use crate::error::{corrupt, Result};
use crate::events::{convert, EventRow};
use crate::notify::notify;
use crate::page::{into_page, TimeCursor};

/// Open investigations for the given seed keys.
pub async fn open_by_seed(pool: &PgPool, keys: &[String]) -> Result<HashMap<String, String>> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT seed_key, id FROM investigations WHERE status = 'open' AND seed_key = ANY($1)")
            .bind(keys)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().collect())
}

/// The open investigation each event belongs to. Events only in closed
/// investigations are treated as unassigned, so new activity starts a new one.
pub async fn membership(pool: &PgPool, event_ids: &[String]) -> Result<HashMap<String, String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT ON (ie.event_id) ie.event_id, ie.investigation_id
         FROM investigation_events ie JOIN investigations i ON i.id = ie.investigation_id
         WHERE ie.event_id = ANY($1) AND i.status = 'open'
         ORDER BY ie.event_id, ie.investigation_id",
    )
    .bind(event_ids)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplyStats {
    pub created: usize,
    pub attached: usize,
    pub linked: usize,
    pub touched: usize,
}

/// Applies a correlation plan and marks `processed` events as correlated, atomically.
pub async fn apply_plan(
    pool: &PgPool,
    plan: &AssignmentPlan,
    processed: &[String],
    now: DateTime<Utc>,
) -> Result<ApplyStats> {
    let mut tx = pool.begin().await?;
    let mut stats = ApplyStats::default();
    let mut by_seed: HashMap<&str, String> = HashMap::new();

    for ni in &plan.new_investigations {
        let inserted: Option<String> = sqlx::query_scalar(
            "INSERT INTO investigations (id, title, seed_key, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)
             ON CONFLICT (seed_key) WHERE status = 'open' DO NOTHING RETURNING id",
        )
        .bind(new_id(INVESTIGATION))
        .bind(&ni.title)
        .bind(&ni.seed_key)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        let id = match inserted {
            Some(id) => {
                stats.created += 1;
                notify(&mut tx, notification_kind::INVESTIGATION_CREATED, json!({ "investigation_id": id })).await?;
                id
            }
            None => {
                sqlx::query_scalar("SELECT id FROM investigations WHERE seed_key = $1 AND status = 'open'")
                    .bind(&ni.seed_key)
                    .fetch_one(&mut *tx)
                    .await?
            }
        };
        by_seed.insert(ni.seed_key.as_str(), id);
    }

    let resolve = |t: &Target| -> Option<String> {
        match t {
            Target::Existing(id) => Some(id.clone()),
            Target::New(seed) => by_seed.get(seed.as_str()).cloned(),
        }
    };

    let mut touched: BTreeSet<String> = BTreeSet::new();
    for a in &plan.attachments {
        let Some(inv) = resolve(&a.target) else { continue };
        let r = sqlx::query(
            "INSERT INTO investigation_events (investigation_id, event_id, added_at, reason) VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
        )
        .bind(&inv)
        .bind(&a.event_id)
        .bind(now)
        .bind(&a.reason)
        .execute(&mut *tx)
        .await?;
        if r.rows_affected() == 1 {
            stats.attached += 1;
            touched.insert(inv);
        }
    }

    for (target, link) in &plan.links {
        let Some(inv) = resolve(target) else { continue };
        // A stronger method replaces a weaker one; never the reverse.
        let link_id: Option<String> = sqlx::query_scalar(
            "INSERT INTO evidence_links (id, investigation_id, from_kind, from_id, to_kind, to_id, relation, method,
                confidence, supporting_event_ids, interval_start, interval_end, limitations, created_at)
             VALUES ($1, $2, 'event', $3, 'event', $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (investigation_id, from_kind, from_id, to_kind, to_id, relation) DO UPDATE SET
               method = EXCLUDED.method, confidence = EXCLUDED.confidence,
               supporting_event_ids = EXCLUDED.supporting_event_ids, limitations = EXCLUDED.limitations,
               interval_start = EXCLUDED.interval_start, interval_end = EXCLUDED.interval_end
             WHERE evidence_links.confidence < EXCLUDED.confidence
             RETURNING id",
        )
        .bind(new_id(LINK))
        .bind(&inv)
        .bind(&link.from_event_id)
        .bind(&link.to_event_id)
        .bind(Relation::CorrelatedWith.as_str())
        .bind(link.method.as_str())
        .bind(link.confidence)
        .bind(&link.supporting_event_ids)
        .bind(link.interval_start)
        .bind(link.interval_end)
        .bind(&link.limitations)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(link_id) = link_id {
            stats.linked += 1;
            notify(&mut tx, notification_kind::EVIDENCE_LINKED, json!({ "investigation_id": inv, "link_id": link_id }))
                .await?;
            touched.insert(inv);
        }
    }

    let touched: Vec<String> = touched.into_iter().collect();
    sqlx::query("UPDATE investigations SET updated_at = $2, risk_dirty = true WHERE id = ANY($1)")
        .bind(&touched)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    for inv in &touched {
        notify(&mut tx, notification_kind::INVESTIGATION_UPDATED, json!({ "investigation_id": inv })).await?;
    }
    stats.touched = touched.len();

    sqlx::query("UPDATE events SET correlated_at = $2 WHERE id = ANY($1)")
        .bind(processed)
        .bind(now)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(stats)
}

#[derive(sqlx::FromRow)]
struct SummaryRow {
    id: String,
    title: String,
    status: String,
    preserved: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    event_count: i64,
    risk_score: Option<f64>,
    risk_level: Option<String>,
    confidence: Option<f64>,
}

fn summary(r: SummaryRow) -> Result<InvestigationSummary> {
    Ok(InvestigationSummary {
        status: parse_status(&r.status)?,
        risk_level: r.risk_level.as_deref().map(|l| RiskLevel::parse(l).ok_or_else(|| corrupt("risk level", l))).transpose()?,
        id: r.id,
        title: r.title,
        preserved: r.preserved,
        created_at: r.created_at,
        updated_at: r.updated_at,
        event_count: r.event_count,
        risk_score: r.risk_score,
        confidence: r.confidence,
    })
}

fn parse_status(s: &str) -> Result<InvestigationStatus> {
    match s {
        "open" => Ok(InvestigationStatus::Open),
        "closed" => Ok(InvestigationStatus::Closed),
        other => Err(corrupt("investigation status", other)),
    }
}

macro_rules! summary_select {
    () => {
        "SELECT i.id, i.title, i.status, i.preserved, i.created_at, i.updated_at,
            (SELECT count(*) FROM investigation_events ie WHERE ie.investigation_id = i.id) AS event_count,
            r.score AS risk_score, r.level AS risk_level, r.confidence AS confidence
         FROM investigations i
         LEFT JOIN LATERAL (
            SELECT score, level, confidence FROM risk_assessments ra
            WHERE ra.investigation_id = i.id ORDER BY assessed_at DESC LIMIT 1
         ) r ON true "
    };
}

/// Newest first.
pub async fn list(
    pool: &PgPool,
    status: Option<InvestigationStatus>,
    cursor: Option<&TimeCursor>,
    limit: i64,
) -> Result<Page<InvestigationSummary>> {
    let rows: Vec<SummaryRow> = sqlx::query_as(concat!(
        summary_select!(),
        "WHERE ($1::text IS NULL OR i.status = $1)
           AND ($2::timestamptz IS NULL OR (i.created_at, i.id) < ($2, $3))
         ORDER BY i.created_at DESC, i.id DESC LIMIT $4"
    ))
    .bind(status.map(InvestigationStatus::as_str))
    .bind(cursor.map(|c| c.at))
    .bind(cursor.map(|c| c.id.as_str()).unwrap_or(""))
    .bind(limit + 1)
    .fetch_all(pool)
    .await?;
    let items = rows.into_iter().map(summary).collect::<Result<Vec<_>>>()?;
    Ok(into_page(items, limit, |s| TimeCursor { at: s.created_at, id: s.id.clone() }.encode()))
}

/// Open investigations, most recently updated first.
pub async fn active(pool: &PgPool, limit: i64) -> Result<Vec<InvestigationSummary>> {
    let rows: Vec<SummaryRow> =
        sqlx::query_as(concat!(summary_select!(), "WHERE i.status = 'open' ORDER BY i.updated_at DESC LIMIT $1"))
            .bind(limit)
            .fetch_all(pool)
            .await?;
    rows.into_iter().map(summary).collect()
}

pub async fn get(pool: &PgPool, id: &str) -> Result<Option<InvestigationSummary>> {
    let row: Option<SummaryRow> = sqlx::query_as(concat!(summary_select!(), "WHERE i.id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(summary).transpose()
}

/// Events of an investigation in timeline order, capped at `limit`.
pub async fn events(pool: &PgPool, id: &str, limit: i64) -> Result<Vec<CanonicalEvent>> {
    let rows: Vec<EventRow> = sqlx::query_as(concat!(
        "SELECT ",
        event_columns!(),
        " FROM events e JOIN investigation_events ie ON ie.event_id = e.id
          WHERE ie.investigation_id = $1 ORDER BY e.ts, e.id LIMIT $2"
    ))
    .bind(id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    convert(rows)
}

#[derive(sqlx::FromRow)]
struct LinkRow {
    id: String,
    investigation_id: String,
    from_kind: String,
    from_id: String,
    to_kind: String,
    to_id: String,
    relation: String,
    method: String,
    confidence: f64,
    supporting_event_ids: Vec<String>,
    interval_start: DateTime<Utc>,
    interval_end: DateTime<Utc>,
    limitations: Option<String>,
    created_at: DateTime<Utc>,
}

fn parse_json_enum<T: serde::de::DeserializeOwned>(what: &str, s: &str) -> Result<T> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).map_err(|_| corrupt(what, s))
}

pub async fn links(pool: &PgPool, id: &str) -> Result<Vec<EvidenceLink>> {
    let rows: Vec<LinkRow> = sqlx::query_as(
        "SELECT id, investigation_id, from_kind, from_id, to_kind, to_id, relation, method, confidence,
            supporting_event_ids, interval_start, interval_end, limitations, created_at
         FROM evidence_links WHERE investigation_id = $1 ORDER BY created_at, id",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(EvidenceLink {
                from_kind: parse_json_enum::<NodeKind>("from_kind", &r.from_kind)?,
                to_kind: parse_json_enum::<NodeKind>("to_kind", &r.to_kind)?,
                relation: parse_json_enum::<Relation>("relation", &r.relation)?,
                method: CorrelationMethod::parse(&r.method).ok_or_else(|| corrupt("method", &r.method))?,
                id: r.id,
                investigation_id: r.investigation_id,
                from_id: r.from_id,
                to_id: r.to_id,
                confidence: r.confidence,
                supporting_event_ids: r.supporting_event_ids,
                interval_start: r.interval_start,
                interval_end: r.interval_end,
                limitations: r.limitations,
                created_at: r.created_at,
            })
        })
        .collect()
}

/// The risk work queue.
pub async fn dirty(pool: &PgPool, limit: i64) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar("SELECT id FROM investigations WHERE risk_dirty ORDER BY updated_at LIMIT $1")
        .bind(limit)
        .fetch_all(pool)
        .await?)
}

/// Stores an assessment and clears the dirty flag in one transaction.
pub async fn save_risk(pool: &PgPool, a: &RiskAssessment) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO risk_assessments (id, investigation_id, score, level, confidence, confidence_tier, rules_version,
            contributions, confidence_factors, assessed_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&a.id)
    .bind(&a.investigation_id)
    .bind(a.score)
    .bind(a.level.as_str())
    .bind(a.confidence)
    .bind(serde_json::to_value(a.confidence_tier)?.as_str().unwrap_or("tentative"))
    .bind(&a.rules_version)
    .bind(Json(&a.contributions))
    .bind(Json(&a.confidence_factors))
    .bind(a.assessed_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE investigations SET risk_dirty = false WHERE id = $1")
        .bind(&a.investigation_id)
        .execute(&mut *tx)
        .await?;
    notify(&mut tx, notification_kind::RISK_UPDATED, json!({ "investigation_id": a.investigation_id })).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn latest_risk(pool: &PgPool, investigation_id: &str) -> Result<Option<RiskAssessment>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        investigation_id: String,
        score: f64,
        level: String,
        confidence: f64,
        rules_version: String,
        contributions: Json<Vec<RuleContribution>>,
        confidence_factors: Json<Vec<String>>,
        assessed_at: DateTime<Utc>,
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, investigation_id, score, level, confidence, rules_version, contributions, confidence_factors, assessed_at
         FROM risk_assessments WHERE investigation_id = $1 ORDER BY assessed_at DESC LIMIT 1",
    )
    .bind(investigation_id)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(RiskAssessment {
            level: RiskLevel::parse(&r.level).ok_or_else(|| corrupt("risk level", &r.level))?,
            confidence_tier: ConfidenceTier::from_value(r.confidence),
            id: r.id,
            investigation_id: r.investigation_id,
            score: r.score,
            confidence: r.confidence,
            rules_version: r.rules_version,
            contributions: r.contributions.0,
            confidence_factors: r.confidence_factors.0,
            assessed_at: r.assessed_at,
        })
    })
    .transpose()
}

/// Distinct event types and asset IDs in an investigation (policy context).
pub async fn facts(pool: &PgPool, investigation_id: &str) -> Result<(BTreeSet<EventType>, BTreeSet<String>)> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT e.event_type, e.asset_id FROM events e
         JOIN investigation_events ie ON ie.event_id = e.id WHERE ie.investigation_id = $1",
    )
    .bind(investigation_id)
    .fetch_all(pool)
    .await?;
    let mut types = BTreeSet::new();
    let mut assets = BTreeSet::new();
    for (t, a) in rows {
        types.insert(EventType::from_str(&t).map_err(|_| corrupt("event_type", &t))?);
        assets.extend(a);
    }
    Ok((types, assets))
}

/// Marks evidence preserved. Returns the stored value read back, for verification.
pub async fn preserve(pool: &PgPool, investigation_id: &str, now: DateTime<Utc>) -> Result<Option<bool>> {
    Ok(sqlx::query_scalar(
        "UPDATE investigations SET preserved = true, updated_at = $2 WHERE id = $1 RETURNING preserved",
    )
    .bind(investigation_id)
    .bind(now)
    .fetch_optional(pool)
    .await?)
}

pub async fn is_preserved(pool: &PgPool, investigation_id: &str) -> Result<Option<bool>> {
    Ok(sqlx::query_scalar("SELECT preserved FROM investigations WHERE id = $1")
        .bind(investigation_id)
        .fetch_optional(pool)
        .await?)
}
