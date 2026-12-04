//! The PHANTOM worker: runs adapters over sensor logs, correlates, assesses risk and
//! runs the response controller. The library form lets tests drive single ticks.

pub mod actions;
pub mod config;
pub mod intel;
pub mod runner;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WorkerError {
    #[error(transparent)]
    Storage(#[from] phantom_storage::StorageError),
    #[error("reading sensor output: {0}")]
    Io(#[from] std::io::Error),
    #[error("background task failed: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
