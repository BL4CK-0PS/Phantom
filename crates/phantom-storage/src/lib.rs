//! PostgreSQL persistence for PHANTOM. Every query is a static SQL string with bind
//! parameters (sqlx 0.9 refuses non-static SQL unless wrapped in `AssertSqlSafe`,
//! which this crate never does).

// Row tuples passed to `sqlx::query_as` mirror each SELECT's column list; a named
// alias per query would only repeat it.
#![allow(clippy::type_complexity)]

/// Column list for `events e`, shared by every event query.
macro_rules! event_columns {
    () => {
        "e.id, e.schema_version, e.raw_event_id, e.sensor_id, e.sensor_kind, e.event_type, e.evidence_type,
         e.ts, e.source_time_raw, e.ingested_at, e.asset_id, e.session_id, e.command_id, e.network, e.process,
         e.rule, e.data, e.quality, e.adapter_version, e.source_file, e.source_offset, e.dedup_key"
    };
}

pub mod control;
pub mod db;
pub mod error;
pub mod events;
pub mod ingest;
pub mod investigations;
pub mod notify;
pub mod page;
pub mod users;
pub mod views;

pub use db::{connect, migrate, MIGRATOR};
pub use error::{Result, StorageError};
pub use page::{clamp_limit, TimeCursor};
pub use sqlx::PgPool;
